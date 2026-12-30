package api_test

import (
	"net/http"
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
)

func TestGitHubUnavailableLinkAndValidation(t *testing.T) {
	s := newFakeSessions() // provider and link client absent: NOT_CONFIGURED (503)
	c := client{t: t, h: publicHandler(unitDeps(s)), cookie: s.add(principal(domain.RoleRequester, domain.RoleAdmin))}
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/api/v1/github/link/complete", `{"code":"","state":"s"}`, 400},
		{"/api/v1/github/link/complete", `{"code":"c","state":"s","token":"forbidden"}`, 400},
		{"/api/v1/github/link/complete", `{"code":"c","state":"s"}`, 503},
		{"/api/v1/admin/drift-events/not-uuid/review", `{"review_status":"RESOLVED","resolution":"ok"}`, 400},
		{"/api/v1/admin/drift-events/00000000-0000-0000-0000-000000000001/review", `{"review_status":"OPEN","resolution":"ok"}`, 400},
	} {
		if r := c.post(tc.path, tc.body); r.Code != tc.want {
			t.Errorf("%s = %d %s", tc.path, r.Code, r.Body)
		}
	}
	if r := c.get("/api/v1/github/link/authorize"); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("authorize=%d %s", r.Code, r.Body)
	}
}
