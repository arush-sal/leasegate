package api

import (
	"encoding/json/v2"
	"net/http"
	"strings"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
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

func (s *server) listProtectedResources(w http.ResponseWriter, _ *http.Request, _ session.Principal) error {
	writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
	return nil
}

func (s *server) adminConfig(http.ResponseWriter, *http.Request, session.Principal) error {
	return notYet("admin configuration view")
}

func (s *server) listNotifications(w http.ResponseWriter, _ *http.Request, _ session.Principal) error {
	writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
	return nil
}

func (s *server) getSlackLink(w http.ResponseWriter, _ *http.Request, _ session.Principal) error {
	writeJSON(w, http.StatusOK, map[string]any{"linked": false})
	return nil
}

func (s *server) startSlackLink(http.ResponseWriter, *http.Request, session.Principal) error {
	return notYet("Slack account linking")
}
