package api_test

import (
	"net/http"
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
)

// Phase 4 stub: every GitHub route refuses (501) until workstream B lands it.
func TestGitHubRoutesDenyByDefault(t *testing.T) {
	s := newFakeSessions()
	c := client{t: t, h: publicHandler(unitDeps(s)), cookie: s.add(principal(domain.RoleRequester, domain.RoleAdmin))}
	for _, p := range []string{"/api/v1/github/orgs", "/api/v1/github/link", "/api/v1/github/link/authorize", "/api/v1/admin/drift-events"} {
		if r := c.get(p); r.Code != http.StatusNotImplemented {
			t.Errorf("GET %s = %d %s", p, r.Code, r.Body)
		}
	}
	if r := c.post("/api/v1/github/link/complete", `{"code":"c","state":"s"}`); r.Code != http.StatusNotImplemented {
		t.Errorf("complete = %d %s", r.Code, r.Body)
	}
}
