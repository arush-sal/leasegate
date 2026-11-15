package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/policies"
)

func TestRun(t *testing.T) {
	defer func(old func(string) string) { getenv = old }(getenv)
	getenv = func(string) string { return "" }
	for _, tc := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"version"}, 0, "leasegate dev commit=none policy=sha256:"},
		{nil, 2, ""},
		{[]string{"bogus"}, 2, ""},
		{[]string{"serve", "-bogus"}, 2, ""},
		{[]string{"serve"}, 1, ""}, // no LEASEGATE_* config: refuses to start
		{[]string{"worker"}, 1, ""},
		{[]string{"migrate"}, 1, ""},
		{[]string{"doctor"}, 1, ""},
	} {
		var o, e bytes.Buffer
		if got := run(tc.args, &o, &e); got != tc.code {
			t.Errorf("run(%v) = %d, want %d", tc.args, got, tc.code)
		}
		if !strings.HasPrefix(o.String(), tc.out) {
			t.Errorf("run(%v) stdout = %q, want prefix %q", tc.args, o.String(), tc.out)
		}
	}
}

// version prints the digest of the bundle actually embedded, and refuses to
// run when the build-time expected digest (-X main.policyDigest) disagrees.
func TestVersionPolicyDigest(t *testing.T) {
	want, err := policy.Digest(policies.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer func(old string) { policyDigest = old }(policyDigest)
	for _, tc := range []struct {
		expected string
		code     int
	}{{"none", 0}, {want, 0}, {"sha256:stale", 1}} {
		policyDigest = tc.expected
		var o, e bytes.Buffer
		code := run([]string{"version"}, &o, &e)
		if code != tc.code {
			t.Fatalf("expected %q: exit %d, want %d (stderr %q)", tc.expected, code, tc.code, e.String())
		}
		if code == 0 && !strings.Contains(o.String(), " policy="+want+" ") {
			t.Fatalf("expected %q: stdout %q lacks embedded digest %s", tc.expected, o.String(), want)
		}
		if code != 0 && o.Len() != 0 {
			t.Fatalf("mismatch printed a version line: %q", o.String())
		}
	}
}

// serve's session layer is the real session.Manager: it fails startup when
// OIDC discovery fails, and otherwise mounts /auth and denies API calls
// without a session cookie.
func TestServeSessions(t *testing.T) {
	var cfg config.Config
	cfg.Env, cfg.Directory.Mode, cfg.Directory.StaticFile = config.EnvDev, "static", "../../tests/fixtures/dev/groups.json"
	cfg.PublicURL = &url.URL{Scheme: "http", Host: "127.0.0.1:8080"}
	cfg.Session.IdleTTL, cfg.Session.AbsoluteTTL = time.Hour, time.Hour
	cfg.OIDC.Issuer = "http://127.0.0.1:1/unreachable"
	if _, _, err := newSessions(t.Context(), cfg, &postgres.Store{}, nil); err == nil {
		t.Fatal("unreachable issuer accepted")
	}

	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"id_token_signing_alg_values_supported":["RS256"]}`,
			issuer, issuer+"/auth", issuer+"/token", issuer+"/keys")
	}))
	t.Cleanup(idp.Close)
	issuer = idp.URL
	cfg.OIDC.Issuer = issuer
	s, auth, err := newSessions(t.Context(), cfg, &postgres.Store{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"GET /auth/login", "GET /auth/callback", "POST /auth/logout"} {
		m, p, _ := strings.Cut(path, " ")
		if _, pattern := auth.(*http.ServeMux).Handler(httptest.NewRequest(m, p, nil)); pattern != path {
			t.Errorf("%s not mounted (got %q)", path, pattern)
		}
	}
	called := false
	rec := httptest.NewRecorder()
	s.RequireSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/me", nil))
	if rec.Code != http.StatusUnauthorized || called {
		t.Fatalf("no cookie = %d (called %v)", rec.Code, called)
	}
}
