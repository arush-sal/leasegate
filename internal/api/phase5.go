package api

import (
	"cmp"
	"encoding/json/v2"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// AdminConfig is GET /admin/config: the effective non-secret configuration.
// The caller (cmd/leasegate serve) sets PolicyDigest, ApprovalReminderSeconds
// and Channels; the API fills the durations and caps it enforces itself.
type AdminConfig struct {
	PolicyDigest            string        `json:"policy_digest"`
	DefaultRequestSeconds   int64         `json:"default_request_seconds"`
	ApprovalTimeoutSeconds  int64         `json:"approval_timeout_seconds"`
	ApprovalReminderSeconds int64         `json:"approval_reminder_seconds"`
	EmergencyMaxSeconds     int64         `json:"emergency_max_seconds"`
	EmergencyMaxPerDay      int           `json:"emergency_max_per_day"`
	Channels                ChannelsState `json:"channels"`
}

// ChannelsState says which channels are enabled; never their secrets.
type ChannelsState struct {
	Slack              bool `json:"slack"`
	Jira               bool `json:"jira"`
	Email              bool `json:"email"`
	JiraStatusTracking bool `json:"jira_status_tracking"`
}

// Phase 5 endpoints (api/openapi.yaml). Deny-by-default stubs until
// workstreams A (extend, config, protected resources, notifications, Core)
// and B (Slack link) implement them: writes are refused, lists are empty.

func notYet(what string) error {
	return errf(http.StatusServiceUnavailable, domain.ErrCodeProviderUnavailable, "%s is not implemented yet", what)
}

type extendBody struct {
	Version         int32  `json:"version"`
	DurationSeconds int64  `json:"duration_seconds"`
	Reason          string `json:"reason"`
}

// extendGrant is FLOW-003 extension: a new PENDING_APPROVAL request for the
// same scope as an ACTIVE grant (requester or beneficiary), authorized as
// extension.create. Once approved its grant shares the broker-owned edge, so
// the old grant's expiry releases only its own reference.
func (s *server) extendGrant(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b extendBody
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	switch {
	case b.DurationSeconds <= 0:
		return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "duration_seconds must be positive")
	case strings.TrimSpace(b.Reason) == "":
		return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "a reason is required")
	}
	ctx := r.Context()
	o := newOp(r, p, "grant.extend", raw)
	if acc, done, err := s.replayed(ctx, o); done || err != nil {
		return respond(w, acc, err)
	}
	q := db.New(s.d.Store.Pool)
	g, err := q.GetGrant(ctx, id)
	if err != nil {
		return found(err)
	}
	req, err := q.GetRequest(ctx, g.RequestID)
	if err != nil {
		return found(err)
	}
	if req.BeneficiaryID != p.IdentityID && req.RequesterID != p.IdentityID {
		return domain.ErrNotFound
	}
	if g.Version != b.Version || g.State != string(domain.GrantActive) {
		return errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "only the current version of an ACTIVE grant can be extended")
	}
	o.extends = &g.ID
	var ent policy.Entitlement
	if err := json.Unmarshal(g.Entitlement, &ent); err != nil {
		return err
	}
	acc, err := s.submit(ctx, p, o, createBody{Provider: g.Provider, EdgeKey: g.EdgeKey, Entitlement: ent,
		DurationSeconds: &b.DurationSeconds, Reason: b.Reason, BeneficiaryID: &req.BeneficiaryID}, false)
	return respond(w, acc, err)
}

type protectedView struct {
	ResourceID      uuid.UUID  `json:"resource_id"`
	Key             string     `json:"key"`
	Provider        string     `json:"provider"`
	Source          string     `json:"source"`
	TagProtected    bool       `json:"tag_protected"`
	AdminSelection  *string    `json:"admin_selection,omitempty"`
	SelectedBy      *uuid.UUID `json:"selected_by,omitempty"`
	SelectionReason *string    `json:"selection_reason,omitempty"`
	ObservedAt      time.Time  `json:"observed_at"`
	Stale           bool       `json:"stale"`
	EvidenceDigest  string     `json:"evidence_digest"`
}

// listProtectedResources is the admin/auditor evidence view (ADR-0012):
// tag, admin selection and freshness against the guard TTL.
func (s *server) listProtectedResources(w http.ResponseWriter, r *http.Request, _ session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	rows, err := db.New(s.d.Store.Pool).ListProtectedResources(r.Context(), db.ListProtectedResourcesParams{Now: s.d.Now(),
		TtlSeconds: int32(s.d.EvidenceTTL / time.Second), Before: before, Lim: limit}) //nolint:gosec // G115: TTL <= 24h
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, newPage(rows, limit, func(p db.ListProtectedResourcesRow) protectedView {
		return protectedView{p.ResourceID, p.Key, p.Provider, p.Source, p.TagProtected, p.AdminSelection, p.SelectedBy,
			p.SelectionReason, p.ObservedAt, p.Stale, p.EvidenceDigest}
	}, func(p db.ListProtectedResourcesRow) uuid.UUID { return p.ID }))
	return nil
}

// adminConfig is the effective non-secret configuration (admin).
func (s *server) adminConfig(w http.ResponseWriter, _ *http.Request, _ session.Principal) error {
	c := s.d.AdminConfig
	c.DefaultRequestSeconds = int64(s.d.DefaultDuration / time.Second)
	c.ApprovalTimeoutSeconds = int64(s.d.ApprovalTimeout / time.Second)
	c.EmergencyMaxSeconds = int64(guard.EmergencyMaxDuration / time.Second)
	c.EmergencyMaxPerDay = s.d.EmergencyMaxPerDay
	writeJSON(w, http.StatusOK, c)
	return nil
}

type notificationView struct {
	ID        uuid.UUID  `json:"id"`
	Topic     string     `json:"topic"`
	RequestID *uuid.UUID `json:"request_id,omitempty"`
	GrantID   *uuid.UUID `json:"grant_id,omitempty"`
	Status    string     `json:"status,omitempty"`
	State     string     `json:"state"`
	CreatedAt time.Time  `json:"created_at"`
}

// listNotifications is the caller's own portal notifications, newest first.
func (s *server) listNotifications(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	rows, err := db.New(s.d.Store.Pool).ListNotifications(r.Context(), db.ListNotificationsParams{RecipientID: p.IdentityID,
		Before: before, Lim: limit})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, newPage(rows, limit, func(n db.ListNotificationsRow) notificationView {
		var pl struct {
			RequestID *uuid.UUID `json:"request_id"`
			GrantID   *uuid.UUID `json:"grant_id"`
			Status    string     `json:"status"`
			State     string     `json:"state"`
			To        string     `json:"to"` // worker grant transitions
		}
		_ = json.Unmarshal(n.Payload, &pl) // server-written payload; unknown members ignored
		pl.Status = cmp.Or(pl.Status, pl.To, pl.State)
		return notificationView{n.ID, n.Topic, pl.RequestID, pl.GrantID, pl.Status, n.State, n.CreatedAt}
	}, func(n db.ListNotificationsRow) uuid.UUID { return n.ID }))
	return nil
}

func (s *server) getSlackLink(w http.ResponseWriter, _ *http.Request, _ session.Principal) error {
	writeJSON(w, http.StatusOK, map[string]any{"linked": false})
	return nil
}

func (s *server) startSlackLink(http.ResponseWriter, *http.Request, session.Principal) error {
	return notYet("Slack account linking")
}
