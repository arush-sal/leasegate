package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/policy"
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

// Until the W2 session manager is wired, serve fails closed: every API call is 401.
func TestServeSessionsFailClosed(t *testing.T) {
	s, auth, err := newSessions()
	if err != nil || auth != nil {
		t.Fatalf("newSessions: %v %v", auth, err)
	}
	called := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	for _, h := range []http.Handler{s.RequireSession(next), s.RequireCSRF(next)} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/requests", nil))
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Fatalf("code = %d", rec.Code)
		}
	}
	if called || s.CSRFToken(t.Context()) != "" {
		t.Fatal("deny-all session layer let a request through")
	}
}
