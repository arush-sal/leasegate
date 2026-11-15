package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

func ptrTo[T any](v T) *T { return &v }

// NewCore returns the channel lifecycle core (channels.Core): the portal's
// request and approval path for Slack and Jira. Every call runs the same
// role gate, OPA policy and Go guards as the matching portal endpoint; the
// channel only supplies the intake (source, external id, audit origin).
func NewCore(d Deps) channels.Core { return &core{s: &server{d: withDefaults(d)}} }

type core struct{ s *server }

func (c *core) op(p session.Principal, in channels.Intake, typ string, body any) (op, error) {
	if !validKey(in.IdempotencyKey) || in.ExternalEventID == "" || (in.Channel != channels.Slack && in.Channel != channels.Jira) {
		return op{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "invalid channel intake")
	}
	raw, err := json.Marshal(body, json.Deterministic(true))
	if err != nil {
		return op{}, err
	}
	o := opFor(p, in.IdempotencyKey, typ, "channel:"+string(in.Channel)+"/"+typ, in.CorrelationID, raw)
	o.origin, o.channel, o.externalID = string(in.Channel), string(in.Channel), &in.ExternalEventID
	return o, nil
}

func hasAny(p session.Principal, roles []domain.Role) bool { return slices.ContainsFunc(roles, p.Has) }

// Submit requests a catalog item for the actor's own mapped principal.
func (c *core) Submit(ctx context.Context, p session.Principal, in channels.Intake, b channels.RequestInput) (channels.Result, error) {
	if !hasAny(p, requesterOrAdmin) {
		return channels.Result{}, chanErr(errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "the requester role is required"))
	}
	i := slices.IndexFunc(c.s.d.Catalog, func(it CatalogItem) bool { return it.ID == b.CatalogID })
	if i < 0 || c.s.d.Catalog[i].Emergency {
		return channels.Result{}, chanErr(errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "unknown catalog item %q", b.CatalogID))
	}
	it := c.s.d.Catalog[i]
	user, err := awsPrincipal(ctx, db.New(c.s.d.Store.Pool), p.IdentityID)
	if err != nil {
		return channels.Result{}, chanErr(err)
	}
	edge, ent, ok := iamRequestEdge(it.TargetKey, user)
	if !ok {
		return channels.Result{}, chanErr(errf(http.StatusForbidden, domain.ErrCodeNotAuthorized,
			"your account has no verified AWS user mapping; ask an admin to map it in the portal"))
	}
	body := createBody{Provider: it.Provider, EdgeKey: edge, Entitlement: policy.Entitlement(ent), DurationSeconds: b.DurationSeconds, Reason: b.Reason}
	o, err := c.op(p, in, "request.create", body)
	if err != nil {
		return channels.Result{}, chanErr(err)
	}
	acc, err := c.s.submit(ctx, p, o, body, false)
	return result(acc), chanErr(err)
}

// Decide approves or rejects a request as the portal does (approver role,
// policy, self-approval refusal, version check).
func (c *core) Decide(ctx context.Context, p session.Principal, in channels.Intake, id uuid.UUID, d channels.Decision) (channels.Result, error) {
	if !hasAny(p, approverOnly) {
		return channels.Result{}, chanErr(errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "the approver role is required"))
	}
	if in.Channel == channels.Jira {
		return channels.Result{}, chanErr(errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "Jira cannot approve requests"))
	}
	action := policy.ActionApprovalReject
	if d.Approve {
		action = policy.ActionApprovalApprove
	}
	b := decisionBody{Version: d.Version, ApprovedDurationSeconds: d.ApprovedDurationSeconds, Reason: d.Reason,
		AcknowledgedReviewDigest: d.AcknowledgedReviewDigest}
	o, err := c.op(p, in, decisionType(action), struct {
		ID uuid.UUID    `json:"id"`
		B  decisionBody `json:"b"`
	}{id, b})
	if err != nil {
		return channels.Result{}, chanErr(err)
	}
	acc, err := c.s.decide(ctx, p, o, id, b, action)
	return result(acc), chanErr(err)
}

// Status is what the principal may see of a request (portal visibility rules).
func (c *core) Status(ctx context.Context, p session.Principal, id uuid.UUID) (channels.RequestStatus, error) {
	req, err := c.s.visibleRequest(ctx, p, id)
	if err != nil {
		return channels.RequestStatus{}, chanErr(err)
	}
	st := channels.RequestStatus{ID: req.ID, Version: req.Version, Status: req.Status, Provider: req.Provider, EdgeKey: req.EdgeKey,
		Link: c.s.link(req.ID)}
	if req.StatusReason != nil {
		st.StatusReason = *req.StatusReason
	}
	g, err := db.New(c.s.d.Store.Pool).GetGrantByRequest(ctx, id)
	switch {
	case err == nil:
		st.GrantID, st.GrantState = &g.ID, g.State
		if g.ReasonCode != nil && st.StatusReason == "" {
			st.StatusReason = *g.ReasonCode
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return channels.RequestStatus{}, chanErr(err)
	}
	return st, nil
}

// link is the portal URL of a request (authenticated portal; never a token).
func (s *server) link(id uuid.UUID) string {
	return strings.TrimSuffix(s.d.PublicURL, "/") + "/requests/" + id.String()
}

func result(a accepted) channels.Result {
	return channels.Result{OperationID: a.OperationID, Status: a.Status, RequestID: a.RequestID, GrantID: a.GrantID}
}

// chanErr maps an API error to a *channels.Error with the same safe text
// the portal would show (internal detail stays in audit and logs).
func chanErr(err error) error {
	if err == nil {
		return nil
	}
	_, code := classify(err)
	msg := publicMessage[code]
	var ae *apiError
	if errors.As(err, &ae) && code != codeInternal {
		msg = ae.msg
	}
	return &channels.Error{Code: code, Message: msg}
}
