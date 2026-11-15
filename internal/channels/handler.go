package channels

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"github.com/arush-sal/leasegate/internal/channels/jira"
	"github.com/arush-sal/leasegate/internal/channels/slack"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/google/uuid"
)

// ModalOpener is a narrow worker-side capability. The API never needs the
// bot credential; deployments can forward this call to a worker.
type ModalOpener func(context.Context, string, map[string]any) error

// HandlerDeps is part of the channels package API.
type HandlerDeps struct {
	Config     config.Config
	Core       Core
	Identities Identities
	Replays    channelhttp.Replays
	Store      *postgres.Store
	Now        func() time.Time
	OpenModal  ModalOpener
	Metrics    *observability.Metrics
}
type handler struct{ d HandlerDeps }

// NewHandler serves only the signed integration endpoints. Pass it as
// api.Deps.Integrations; no session or CSRF bypass is used for portal routes.
func NewHandler(d HandlerDeps) http.Handler {
	// Handlers retain only verification secrets, never provider write credentials.
	d.Config.Slack.BotToken = ""
	d.Config.Jira.APIToken = ""
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Replays == nil && d.Store != nil {
		d.Replays = ReplayStore{db.New(d.Store.Pool)}
	}
	if d.Replays != nil && d.Metrics != nil {
		d.Replays = measuredReplays{d.Replays, d.Metrics}
	}
	h := handler{d}
	m := http.NewServeMux()
	m.HandleFunc("POST /api/v1/integrations/slack/commands", h.commands)
	m.HandleFunc("POST /api/v1/integrations/slack/interactions", h.interactions)
	m.HandleFunc("POST /api/v1/integrations/jira/webhook", h.jira)
	return m
}
func safeError(err error) string {
	if errors.Is(err, ErrUnlinked) {
		return "link your account in the portal"
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Message
	}
	return "unable to complete the request"
}
func ephemeral(w http.ResponseWriter, text string) {
	channelhttp.JSON(w, 200, map[string]string{"response_type": "ephemeral", "text": text})
}
func (h handler) slackForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if !h.d.Config.Slack.Enabled {
		channelhttp.Unauthorized(w)
		return nil, false
	}
	c := h.d.Config.Slack
	b, err := (slack.Verifier{Secret: c.SigningSecret, Window: c.ReplayWindow, Now: h.d.Now, Replays: h.d.Replays}).Verify(w, r)
	if err != nil {
		channelhttp.Unauthorized(w)
		return nil, false
	}
	f, err := url.ParseQuery(string(b))
	if err != nil {
		ephemeral(w, "invalid form")
		return nil, false
	}
	return f, true
}
func slackExternal(team, user string) string {
	if !ValidSlackID(team + ":" + user) {
		return ""
	}
	return team + ":" + user
}
func (h handler) intake(r *http.Request, c Channel, event, key string) Intake {
	return Intake{Channel: c, ExternalEventID: event, IdempotencyKey: string(c) + ":" + key, CorrelationID: observability.CorrelationID(r.Context())}
}
func (h handler) commands(w http.ResponseWriter, r *http.Request) {
	f, ok := h.slackForm(w, r)
	if !ok {
		return
	}
	args := strings.Fields(f.Get("text"))
	if len(args) == 0 || args[0] == "help" {
		ephemeral(w, "/leasegate link <code> | request <catalog-id> [duration] <reason> | status <request-id>")
		return
	}
	external := slackExternal(f.Get("team_id"), f.Get("user_id"))
	if external == "" {
		ephemeral(w, "invalid Slack identity")
		return
	}
	if args[0] == "link" {
		if len(args) != 2 || h.d.Store == nil {
			ephemeral(w, "invalid link code")
			return
		}
		if err := ConsumeLink(r.Context(), h.d.Store, external, args[1], h.d.Now()); err != nil {
			ephemeral(w, "invalid or expired link code")
			return
		}
		ephemeral(w, "account linked")
		return
	}
	if h.d.Identities == nil || h.d.Core == nil {
		ephemeral(w, "channel unavailable")
		return
	}
	p, err := h.d.Identities.Resolve(r.Context(), Slack, external)
	if err != nil {
		ephemeral(w, safeError(err))
		return
	}
	switch args[0] {
	case "request":
		if len(args) < 3 || f.Get("trigger_id") == "" {
			ephemeral(w, "request requires catalog, reason and trigger id")
			return
		}
		b := RequestInput{CatalogID: args[1]}
		rest := args[2:]
		if sec, ok := duration(rest[0]); ok {
			b.DurationSeconds = &sec
			rest = rest[1:]
		}
		b.Reason = strings.Join(rest, " ")
		if b.Reason == "" {
			ephemeral(w, "reason required")
			return
		}
		result, err := h.d.Core.Submit(r.Context(), p, h.intake(r, Slack, f.Get("trigger_id"), f.Get("trigger_id")), b)
		if err != nil {
			ephemeral(w, safeError(err))
			return
		}
		text := result.Status
		if result.RequestID != nil {
			text += " " + result.RequestID.String()
		}
		ephemeral(w, text)
	case "status":
		if len(args) != 2 {
			ephemeral(w, "status requires a request id")
			return
		}
		id, err := uuid.Parse(args[1])
		if err != nil {
			ephemeral(w, "invalid request id")
			return
		}
		s, err := h.d.Core.Status(r.Context(), p, id)
		if err != nil {
			ephemeral(w, safeError(err))
			return
		}
		ephemeral(w, strings.TrimSpace(s.Status+" "+s.GrantState+" "+s.StatusReason+"\n"+s.Link))
	default:
		ephemeral(w, "unknown command; use help")
	}
}
func duration(s string) (int64, bool) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, true
	}
	d, err := time.ParseDuration(s)
	if err != nil || d%time.Second != 0 {
		return 0, false
	}
	return int64(d / time.Second), true
}

type interaction struct {
	Type string `json:"type"`
	Team struct {
		ID string `json:"id"`
	} `json:"team"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	TriggerID string `json:"trigger_id"`
	Actions   []struct {
		ID    string `json:"action_id"`
		Value string `json:"value"`
		TS    string `json:"action_ts"`
	} `json:"actions"`
	View struct {
		ID              string `json:"id"`
		CallbackID      string `json:"callback_id"`
		PrivateMetadata string `json:"private_metadata"`
		State           struct {
			Values map[string]map[string]struct {
				Value string `json:"value"`
			} `json:"values"`
		} `json:"state"`
	} `json:"view"`
}

func (h handler) interactions(w http.ResponseWriter, r *http.Request) {
	f, ok := h.slackForm(w, r)
	if !ok {
		return
	}
	var b interaction
	if json.Unmarshal([]byte(f.Get("payload")), &b) != nil {
		ephemeral(w, "invalid interaction")
		return
	}
	external := slackExternal(b.Team.ID, b.User.ID)
	if external == "" || h.d.Identities == nil || h.d.Core == nil {
		ephemeral(w, "invalid interaction")
		return
	}
	p, err := h.d.Identities.Resolve(r.Context(), Slack, external)
	if err != nil {
		ephemeral(w, safeError(err))
		return
	}
	var value, action, key, reason string
	switch b.Type {
	case "block_actions":
		if len(b.Actions) != 1 {
			ephemeral(w, "invalid action")
			return
		}
		action = b.Actions[0].ID
		value = b.Actions[0].Value
		key = b.TriggerID
		if action != "approve" && action != "reject" {
			ephemeral(w, "unknown action")
			return
		}
	case "view_submission":
		if b.View.CallbackID != "leasegate_reject" {
			ephemeral(w, "unknown view")
			return
		}
		action = "reject"
		value = b.View.PrivateMetadata
		key = b.View.ID + ":" + channelhttp.Digest([]byte(f.Get("payload")))[:32]
		reason = strings.TrimSpace(b.View.State.Values["reason"]["reason"].Value)
		if reason == "" {
			channelhttp.JSON(w, 200, map[string]any{"response_action": "errors", "errors": map[string]string{"reason": "reason required"}})
			return
		}
	default:
		ephemeral(w, "unsupported interaction")
		return
	}
	rawID, rawVersion, hasVersion := strings.Cut(value, ":")
	id, err := uuid.Parse(rawID)
	if err != nil || key == "" {
		ephemeral(w, "invalid action")
		return
	}
	var version int32
	if hasVersion {
		n, e := strconv.ParseInt(rawVersion, 10, 32)
		if e != nil || n < 1 {
			ephemeral(w, "invalid version")
			return
		}
		version = int32(n)
	} else {
		s, e := h.d.Core.Status(r.Context(), p, id)
		if e != nil {
			ephemeral(w, safeError(e))
			return
		}
		version = s.Version
	}
	if action == "reject" && b.Type == "block_actions" {
		if h.d.OpenModal == nil {
			ephemeral(w, "open this request in the portal to reject with a reason")
			return
		}
		view := map[string]any{"type": "modal", "callback_id": "leasegate_reject", "private_metadata": fmt.Sprintf("%s:%d", id, version), "title": map[string]string{"type": "plain_text", "text": "Reject request"}, "submit": map[string]string{"type": "plain_text", "text": "Reject"}, "blocks": []any{map[string]any{"type": "input", "block_id": "reason", "label": map[string]string{"type": "plain_text", "text": "Reason"}, "element": map[string]any{"type": "plain_text_input", "action_id": "reason", "multiline": true}}}}
		if h.d.OpenModal(r.Context(), b.TriggerID, view) != nil {
			ephemeral(w, "unable to open rejection form")
			return
		}
		channelhttp.JSON(w, 200, map[string]any{})
		return
	}
	_, err = h.d.Core.Decide(r.Context(), p, h.intake(r, Slack, key, key), id, Decision{Approve: action == "approve", Version: version, Reason: reason})
	if err != nil {
		if b.Type == "view_submission" {
			channelhttp.JSON(w, 200, map[string]any{"response_action": "errors", "errors": map[string]string{"reason": safeError(err)}})
		} else {
			ephemeral(w, safeError(err))
		}
		return
	}
	if b.Type == "view_submission" {
		channelhttp.JSON(w, 200, map[string]any{})
		return
	}
	// the accepted write carries the grant state (PLANNED); say what the approver did
	if action == "approve" {
		ephemeral(w, "APPROVED")
		return
	}
	ephemeral(w, "REJECTED")
}
func (h handler) jira(w http.ResponseWriter, r *http.Request) {
	c := h.d.Config.Jira
	if !c.Enabled {
		channelhttp.Unauthorized(w)
		return
	}
	raw, err := (jira.Verifier{Secret: c.WebhookSecret, Replays: h.d.Replays}).Verify(w, r)
	if err != nil {
		channelhttp.Unauthorized(w)
		return
	}
	var b struct {
		Event string `json:"webhookEvent"`
		User  struct {
			AccountID string `json:"accountId"`
		} `json:"user"`
		Issue struct {
			Key    string                     `json:"key"`
			Fields map[string]json.RawMessage `json:"fields"`
		} `json:"issue"`
	}
	if json.Unmarshal(raw, &b) != nil {
		channelhttp.JSON(w, 400, map[string]string{"code": "INVALID_REQUEST", "message": "invalid webhook"})
		return
	}
	if b.Event != "jira:issue_created" {
		channelhttp.JSON(w, 200, map[string]string{"status": "ignored"})
		return
	}
	var reporter struct {
		AccountID string `json:"accountId"`
	}
	var catalog, reason string
	if b.User.AccountID == "" || json.Unmarshal(b.Issue.Fields["reporter"], &reporter) != nil || reporter.AccountID == "" || json.Unmarshal(b.Issue.Fields[c.CatalogField], &catalog) != nil || catalog == "" || json.Unmarshal(b.Issue.Fields[c.ReasonField], &reason) != nil || strings.TrimSpace(reason) == "" || b.Issue.Key == "" {
		channelhttp.JSON(w, 400, map[string]string{"code": "INVALID_REQUEST", "message": "required fields missing"})
		return
	}
	// Reporter is user-editable in Jira; the signed initiating user is the actor.
	// On-behalf requests must go through the portal's admin on-behalf check.
	if reporter.AccountID != b.User.AccountID {
		channelhttp.JSON(w, 403, map[string]string{"code": "NOT_AUTHORIZED", "message": "reporter must be the initiating user; use the portal for on-behalf requests"})
		return
	}
	var seconds *int64
	if d := b.Issue.Fields[c.DurationField]; len(d) > 0 && string(d) != "null" {
		var s string
		var n int64
		var ok bool
		if json.Unmarshal(d, &n) == nil {
			ok = true
		} else if json.Unmarshal(d, &s) == nil {
			n, ok = duration(s)
		}
		if !ok {
			channelhttp.JSON(w, 400, map[string]string{"code": "INVALID_REQUEST", "message": "invalid duration"})
			return
		}
		seconds = &n
	}
	if h.d.Identities == nil || h.d.Core == nil {
		channelhttp.Unauthorized(w)
		return
	}
	p, err := h.d.Identities.Resolve(r.Context(), Jira, b.User.AccountID)
	if err != nil {
		channelhttp.JSON(w, 403, map[string]string{"code": "NOT_AUTHORIZED", "message": safeError(err)})
		return
	}
	res, err := h.d.Core.Submit(r.Context(), p, h.intake(r, Jira, b.Issue.Key, r.Header.Get("X-Atlassian-Webhook-Identifier")), RequestInput{CatalogID: catalog, DurationSeconds: seconds, Reason: reason})
	if err != nil {
		channelhttp.JSON(w, 403, map[string]string{"code": "NOT_AUTHORIZED", "message": safeError(err)})
		return
	}
	channelhttp.JSON(w, 200, map[string]any{"status": res.Status, "request_id": res.RequestID})
}

type measuredReplays struct {
	channelhttp.Replays
	metrics *observability.Metrics
}

func (m measuredReplays) Claim(ctx context.Context, channel, digest string) (bool, error) {
	ok, err := m.Replays.Claim(ctx, channel, digest)
	if err == nil && !ok {
		m.metrics.WebhookReplayRejected.Inc()
	}
	return ok, err
}
