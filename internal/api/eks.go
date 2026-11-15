package api

import (
	"net/http"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
)

// Phase 3 EKS endpoints (api/openapi.yaml). Deny-by-default stubs until
// workstream B implements them: no cluster is listed and no allowlist change
// is accepted.

func (s *server) listEKSClusters(w http.ResponseWriter, _ *http.Request, _ session.Principal) error {
	writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
	return nil
}

func (s *server) updateEKSAllowlist(_ http.ResponseWriter, _ *http.Request, _ session.Principal) error {
	return errf(http.StatusServiceUnavailable, domain.ErrCodeProviderUnavailable, "eks allowlist updates are not implemented yet")
}
