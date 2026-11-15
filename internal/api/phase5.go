package api

import (
	"net/http"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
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
