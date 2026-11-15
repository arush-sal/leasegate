package api

import (
	"net/http"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
)

// githubStub serves every Phase 4 GitHub route until workstream B lands it:
// deny by default (501, nothing read or written).
func (*server) githubStub(http.ResponseWriter, *http.Request, session.Principal) error {
	return errf(http.StatusNotImplemented, domain.ErrCodeProviderUnavailable, "github: not implemented yet")
}
