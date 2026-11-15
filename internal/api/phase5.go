package api

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/domain"
)

// Phase 5 endpoints (api/openapi.yaml). Deny-by-default stubs until
// workstreams A (extend, config, protected resources, notifications, Core)
// and B (Slack link) implement them: writes are refused, lists are empty.

func notYet(what string) error {
	return errf(http.StatusServiceUnavailable, domain.ErrCodeProviderUnavailable, "%s is not implemented yet", what)
}

func (s *server) extendGrant(http.ResponseWriter, *http.Request, session.Principal) error {
	return notYet("grant extension")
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

// NewCore returns the channel lifecycle core: the portal's request and
// approval path for Slack and Jira (channels.Core). Stub: every call is
// refused until workstream A implements it.
func NewCore(_ Deps) channels.Core { return denyCore{} }

type denyCore struct{}

var errCoreNotYet = &channels.Error{Code: domain.ErrCodeNotAuthorized, Message: "channel requests are not available yet"}

func (denyCore) Submit(context.Context, session.Principal, channels.Intake, channels.RequestInput) (channels.Result, error) {
	return channels.Result{}, errCoreNotYet
}

func (denyCore) Decide(context.Context, session.Principal, channels.Intake, uuid.UUID, channels.Decision) (channels.Result, error) {
	return channels.Result{}, errCoreNotYet
}

func (denyCore) Status(context.Context, session.Principal, uuid.UUID) (channels.RequestStatus, error) {
	return channels.RequestStatus{}, errCoreNotYet
}
