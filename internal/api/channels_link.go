package api

import (
	"errors"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/jackc/pgx/v5"
	"net/http"
)

// slackLinkState and issueSlackLink replace the phase5.go stubs when the
// supervisor merges workstreams (route-table wiring is outside B ownership).
func (s *server) slackLinkState(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	m, err := db.New(s.d.Store.Pool).ActiveMapping(r.Context(), db.ActiveMappingParams{IdentityID: p.IdentityID, Provider: "slack"})
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 200, map[string]any{"linked": false})
		return nil
	}
	if err != nil {
		return err
	}
	linked := m.ProofAt != nil && (m.VerificationMethod == "portal_link_code" || m.VerificationMethod == "admin_review")
	out := map[string]any{"linked": linked}
	if linked {
		out["slack_user"] = m.ProviderPrincipalID
		out["verification_method"] = m.VerificationMethod
		out["proof_at"] = m.ProofAt
	}
	writeJSON(w, 200, out)
	return nil
}
func (s *server) issueSlackLink(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	// This GET creates a capability: retain the write-role and rate guards.
	if !p.Has("requester") && !p.Has("approver") && !p.Has("admin") {
		return errf(403, "NOT_AUTHORIZED", "role required")
	}
	if !s.d.AdminConfig.Channels.Slack {
		return notConfigured("Slack linking")
	}
	if _, ok := s.limiter.allow(p.IdentityID, s.d.Now()); !ok {
		return errf(429, "RATE_LIMITED", "write budget exhausted")
	}
	code, expires, err := channels.IssueLink(r.Context(), db.New(s.d.Store.Pool), p.IdentityID, s.d.Now())
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"code": code, "expires_at": expires, "command": "/leasegate link " + code})
	return nil
}
