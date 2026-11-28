//go:build integration

package session

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/oidc"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

type fakeAuth struct {
	id     *oidc.Identity
	err    error
	starts int
}

func (f *fakeAuth) AuthStart() (oidc.AuthRequest, error) {
	f.starts++
	n := fmt.Sprint(f.starts) + "-" + time.Now().Format("150405.000000000")
	return oidc.AuthRequest{URL: "https://dex.test/auth?state=st" + n, State: "st" + n, Nonce: "no" + n, Verifier: "ve" + n}, nil
}

func (f *fakeAuth) Complete(_ context.Context, ar oidc.AuthRequest, gotState, _ string) (*oidc.Identity, error) {
	if f.err != nil {
		return nil, f.err
	}
	if gotState != ar.State {
		return nil, errors.New("oidc: state mismatch")
	}
	return f.id, nil
}

type env struct {
	t    *testing.T
	m    *Manager
	st   *postgres.Store
	fa   *fakeAuth
	gv   *authpolicy.FakeGroupVerifier
	now  time.Time
	key  string
	h    http.Handler
	logs *syncBuf // the manager's (production, redacting) logger output
}

func (e *env) clock() time.Time { return e.now }

func newEnv(t *testing.T, mut func(*authpolicy.Config, *Config)) *env {
	t.Helper()
	e := &env{t: t, now: time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC),
		st: &postgres.Store{Pool: pgtest.Migrated(t)}, gv: &authpolicy.FakeGroupVerifier{Members: map[string]bool{}},
		fa: &fakeAuth{id: &oidc.Identity{Subject: "sub-alice", Email: "alice@example.com", Connector: "google", UpstreamSubject: "u1"}}}
	pc := authpolicy.Config{AllowedDomains: []string{"example.com"}, AllowedConnectors: []string{"google"},
		AllowedUsers: []string{"alice@example.com"}, AllowedGroups: []string{"eng@example.com"},
		AdminUsers: []string{"root@example.com"}, AdminGroups: []string{"admins@example.com"},
		AuditorUsers: []string{"aud@example.com"}, AuditorGroups: []string{"auditors@example.com"},
		CacheTTL: time.Minute, StaleGrace: time.Hour, Now: e.clock}
	e.key = "test-audit-pseudonym-key-0123456789"
	sc := Config{IdleTTL: 30 * time.Minute, AbsoluteTTL: 12 * time.Hour, AuditPseudonymKey: e.key}
	if mut != nil {
		mut(&pc, &sc)
	}
	pub, _ := url.Parse("https://leasegate.example.com")
	e.logs = &syncBuf{}
	e.m = newManager(e.st, e.fa, authpolicy.New(pc, e.gv), sc, pub, e.clock, observability.NewLogger(e.logs, slog.LevelDebug))
	mux := http.NewServeMux()
	e.m.Routes(mux)
	mux.Handle("GET /api/v1/me", e.m.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := FromContext(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]any{"email": p.Email, "roles": p.Roles, "csrf": e.m.CSRFToken(r.Context())})
	})))
	mux.Handle("POST /api/v1/thing", e.m.RequireSession(e.m.RequireCSRF(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))))
	e.h = mux
	return e
}

func (e *env) do(method, path string, cookies []*http.Cookie, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://leasegate.example.com"+path, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func cookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// loginStart returns the pre-login cookie and the state sent to the issuer.
func (e *env) loginStart(path string) (*http.Cookie, string) {
	e.t.Helper()
	w := e.do("GET", path, nil, nil)
	if w.Code != http.StatusFound {
		e.t.Fatalf("login status %d: %s", w.Code, w.Body)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	c := cookie(w, LoginCookieName(false))
	if c == nil {
		e.t.Fatal("no pre-login cookie")
	}
	return c, loc.Query().Get("state")
}

// login runs the full flow and returns the callback response and session cookie.
func (e *env) login() (*httptest.ResponseRecorder, *http.Cookie) {
	e.t.Helper()
	c, state := e.loginStart("/auth/login")
	w := e.do("GET", "/auth/callback?code=abc&state="+url.QueryEscape(state), []*http.Cookie{c}, nil)
	return w, cookie(w, CookieName(false))
}

func (e *env) mustLogin() *http.Cookie {
	e.t.Helper()
	w, c := e.login()
	if w.Code != http.StatusFound || c == nil {
		e.t.Fatalf("login failed: %d %s", w.Code, w.Body)
	}
	return c
}

func (e *env) sessionCount() int {
	var n int
	if err := e.st.Pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions").Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestCookieAttributes(t *testing.T) {
	e := newEnv(t, nil)
	pre, _ := e.loginStart("/auth/login")
	w, sc := e.login()
	for _, c := range []*http.Cookie{pre, sc} {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
			t.Errorf("cookie attrs: %+v", c)
		}
	}
	if sc.Name != "__Host-leasegate_session" {
		t.Errorf("name %q", sc.Name)
	}
	if got := cookie(w, LoginCookieName(false)); got == nil || got.MaxAge >= 0 {
		t.Errorf("pre-login cookie not cleared: %+v", got)
	}
}

func TestInsecureDevCookies(t *testing.T) {
	e := newEnv(t, func(_ *authpolicy.Config, s *Config) { s.InsecureDevCookies = true })
	w := e.do("GET", "/auth/login", nil, nil)
	c := cookie(w, LoginCookieName(true))
	if c == nil || c.Secure || strings.HasPrefix(c.Name, "__Host-") || !c.HttpOnly {
		t.Errorf("dev cookie: %+v", c)
	}
}

func TestSessionFixation(t *testing.T) {
	e := newEnv(t, nil)
	pre, state := e.loginStart("/auth/login")
	w := e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, nil)
	sc := cookie(w, CookieName(false))
	if sc == nil || sc.Value == pre.Value {
		t.Fatalf("session token not rotated: %+v", sc)
	}
	// The pre-login token must not authenticate as a session.
	as := &http.Cookie{Name: CookieName(false), Value: pre.Value} //nolint:gosec // test request cookie
	if w := e.do("GET", "/api/v1/me", []*http.Cookie{as}, nil); w.Code != 401 {
		t.Errorf("pre-login token accepted: %d", w.Code)
	}
	// An attacker-planted session cookie presented at callback is not reused.
	pre2, state2 := e.loginStart("/auth/login")
	planted := &http.Cookie{Name: CookieName(false), Value: "attacker-chosen"} //nolint:gosec // test request cookie
	w = e.do("GET", "/auth/callback?code=x&state="+state2, []*http.Cookie{pre2, planted}, nil)
	if sc2 := cookie(w, CookieName(false)); sc2 == nil || sc2.Value == "attacker-chosen" {
		t.Errorf("planted cookie reused: %+v", sc2)
	}
	if w := e.do("GET", "/api/v1/me", []*http.Cookie{planted}, nil); w.Code != 401 {
		t.Errorf("planted token accepted: %d", w.Code)
	}
}

func TestCallbackReplayAndStateMismatch(t *testing.T) {
	e := newEnv(t, nil)
	pre, state := e.loginStart("/auth/login")
	if w := e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, nil); w.Code != http.StatusFound {
		t.Fatalf("first callback %d", w.Code)
	}
	if w := e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, nil); w.Code != 400 {
		t.Errorf("replay = %d, want 400", w.Code)
	}
	n := e.sessionCount()
	pre, _ = e.loginStart("/auth/login")
	if w := e.do("GET", "/auth/callback?code=x&state=wrong", []*http.Cookie{pre}, nil); w.Code != 400 {
		t.Errorf("state mismatch = %d", w.Code)
	}
	if e.sessionCount() != n {
		t.Error("session created on state mismatch")
	}
	// the failed attempt consumed the row too: the right state no longer works
	if w := e.do("GET", "/auth/callback?code=x&state=whatever", []*http.Cookie{pre}, nil); w.Code != 400 {
		t.Errorf("reuse after failure = %d", w.Code)
	}
	// no cookie at all
	if w := e.do("GET", "/auth/callback?code=x&state="+state, nil, nil); w.Code != 400 {
		t.Errorf("no pre-login cookie = %d", w.Code)
	}
}

func TestCallbackExpiredAuthRequest(t *testing.T) {
	e := newEnv(t, nil)
	pre, state := e.loginStart("/auth/login")
	e.now = e.now.Add(11 * time.Minute)
	if w := e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, nil); w.Code != 400 {
		t.Errorf("expired auth request = %d", w.Code)
	}
}

func TestReturnToOnlyRelative(t *testing.T) {
	for in, want := range map[string]string{"": "/", "/requests": "/requests", "//evil.com": "/", "https://evil.com": "/",
		"/\\evil.com": "/", "evil": "/", "/a?b=c": "/a?b=c", "/approvals/abc?tab=review": "/approvals/abc?tab=review", "/\r\nX: y": "/"} {
		if got := safeReturnTo(in); got != want {
			t.Errorf("safeReturnTo(%q) = %q, want %q", in, got, want)
		}
	}
	e := newEnv(t, nil)
	pre, state := e.loginStart("/auth/login?return_to=%2Fapprovals%2Fabc%3Ftab%3Dreview")
	w := e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, nil)
	if w.Header().Get("Location") != "/approvals/abc?tab=review" {
		t.Errorf("Location = %q", w.Header().Get("Location"))
	}
}

func TestMeAndExpiry(t *testing.T) {
	e := newEnv(t, nil)
	sc := e.mustLogin()
	w := e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "alice@example.com") {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	// idle: activity keeps the session alive past the idle TTL since login
	e.now = e.now.Add(20 * time.Minute)
	if w := e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil); w.Code != 200 {
		t.Fatalf("within idle: %d", w.Code)
	}
	e.now = e.now.Add(20 * time.Minute)
	if w := e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil); w.Code != 200 {
		t.Fatalf("sliding idle: %d", w.Code)
	}
	e.now = e.now.Add(31 * time.Minute)
	w = e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil)
	assertNotAuthorized(t, w)
	// absolute
	e2 := newEnv(t, func(_ *authpolicy.Config, s *Config) { s.AbsoluteTTL = time.Hour })
	sc = e2.mustLogin()
	for range 5 { // keep the session active every 20 minutes
		e2.now = e2.now.Add(20 * time.Minute)
		if e2.now.Sub(time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)) >= time.Hour {
			break
		}
		if w := e2.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil); w.Code != 200 {
			t.Fatalf("active session died early: %d", w.Code)
		}
	}
	e2.now = e2.now.Add(time.Minute)
	assertNotAuthorized(t, e2.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil))
}

func assertNotAuthorized(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	var body struct{ Code, Message string }
	if w.Code != 401 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Code != "NOT_AUTHORIZED" || body.Message == "" ||
		w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("want 401 NOT_AUTHORIZED json, got %d %q %v", w.Code, w.Body, w.Header())
	}
}

func TestNoCookieIs401(t *testing.T) {
	assertNotAuthorized(t, newEnv(t, nil).do("GET", "/api/v1/me", nil, nil))
}

func TestStoresOnlyHashes(t *testing.T) {
	e := newEnv(t, nil)
	sc := e.mustLogin()
	var n int
	err := e.st.Pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions WHERE token_hash = convert_to($1, 'UTF8')", sc.Value).Scan(&n)
	if err != nil || n != 0 {
		t.Errorf("raw token stored? n=%d err=%v", n, err)
	}
	if err := e.st.Pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions WHERE token_hash = sha256(convert_to($1, 'UTF8'))", sc.Value).Scan(&n); err != nil || n != 1 {
		t.Errorf("sha256(token) not stored: n=%d err=%v", n, err)
	}
}

func TestLogoutRevokes(t *testing.T) {
	e := newEnv(t, nil)
	sc := e.mustLogin()
	csrf := e.csrf(sc)
	if w := e.do("POST", "/auth/logout", []*http.Cookie{sc}, nil); w.Code != 403 {
		t.Fatalf("logout w/o csrf = %d", w.Code)
	}
	w := e.do("POST", "/auth/logout", []*http.Cookie{sc}, map[string]string{"X-CSRF-Token": csrf})
	if w.Code != 204 && w.Code != 302 {
		t.Fatalf("logout = %d", w.Code)
	}
	if c := cookie(w, CookieName(false)); c == nil || c.MaxAge >= 0 {
		t.Errorf("cookie not cleared: %+v", c)
	}
	var revoked bool
	if err := e.st.Pool.QueryRow(context.Background(), "SELECT revoked_at IS NOT NULL FROM sessions").Scan(&revoked); err != nil || !revoked {
		t.Errorf("row not revoked: %v %v", revoked, err)
	}
	assertNotAuthorized(t, e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil))
}

func (e *env) csrf(sc *http.Cookie) string {
	e.t.Helper()
	w := e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil)
	var b struct{ CSRF string }
	if json.Unmarshal(w.Body.Bytes(), &b) != nil || b.CSRF == "" {
		e.t.Fatalf("no csrf in %s", w.Body)
	}
	return b.CSRF
}

func TestCSRF(t *testing.T) {
	e := newEnv(t, nil)
	sc := e.mustLogin()
	good := e.csrf(sc)
	ck := []*http.Cookie{sc}
	for name, tc := range map[string]struct {
		hdr  map[string]string
		code int
	}{
		"missing token":       {nil, 403},
		"wrong token":         {map[string]string{"X-CSRF-Token": good + "x"}, 403},
		"empty token":         {map[string]string{"X-CSRF-Token": ""}, 403},
		"good token":          {map[string]string{"X-CSRF-Token": good}, 204},
		"cross-site fetch":    {map[string]string{"X-CSRF-Token": good, "Sec-Fetch-Site": "cross-site"}, 403},
		"foreign origin":      {map[string]string{"X-CSRF-Token": good, "Origin": "https://evil.example"}, 403},
		"same-origin fetch":   {map[string]string{"X-CSRF-Token": good, "Sec-Fetch-Site": "same-origin"}, 204},
		"public origin":       {map[string]string{"X-CSRF-Token": good, "Origin": "https://leasegate.example.com"}, 204},
		"other session token": {map[string]string{"X-CSRF-Token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, 403},
	} {
		if w := e.do("POST", "/api/v1/thing", ck, tc.hdr); w.Code != tc.code {
			t.Errorf("%s: %d, want %d", name, w.Code, tc.code)
		}
	}
	// token is bound to its session
	e.fa.id = &oidc.Identity{Subject: "sub-alice", Email: "alice@example.com", Connector: "google"}
	sc2 := e.mustLogin()
	if w := e.do("POST", "/api/v1/thing", []*http.Cookie{sc2}, map[string]string{"X-CSRF-Token": good}); w.Code != 403 {
		t.Errorf("csrf of another session accepted: %d", w.Code)
	}
	// no session: 401 before CSRF
	if w := e.do("POST", "/api/v1/thing", nil, map[string]string{"X-CSRF-Token": good}); w.Code != 401 {
		t.Errorf("no session = %d", w.Code)
	}
}

func TestOutsideAllowedGroupsForbidden(t *testing.T) {
	e := newEnv(t, nil)
	e.fa.id = &oidc.Identity{Subject: "sub-bob", Email: "bob@example.com", Connector: "google"}
	w, sc := e.login()
	if w.Code != 403 || sc != nil || e.sessionCount() != 0 {
		t.Errorf("bob: %d cookie=%v sessions=%d", w.Code, sc, e.sessionCount())
	}
	e.fa.id = &oidc.Identity{Subject: "sub-x", Email: "alice@example.com", Connector: "local"}
	if w, sc := e.login(); w.Code != 403 || sc != nil {
		t.Errorf("wrong connector: %d", w.Code)
	}
	e.fa.err = errors.New("oidc: nonce mismatch")
	if w, sc := e.login(); w.Code != 401 && w.Code != 400 || sc != nil {
		t.Errorf("oidc failure: %d", w.Code)
	}
}

func TestDisabledIdentity(t *testing.T) {
	e := newEnv(t, nil)
	sc := e.mustLogin()
	if _, err := e.st.Pool.Exec(context.Background(), "UPDATE identities SET status='disabled'"); err != nil {
		t.Fatal(err)
	}
	assertNotAuthorized(t, e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil))
	if w, sc := e.login(); w.Code != 403 || sc != nil {
		t.Errorf("disabled login: %d", w.Code)
	}
}

func roles(t *testing.T, e *env, sc *http.Cookie) []domain.Role {
	t.Helper()
	w := e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil)
	var b struct{ Roles []domain.Role }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &b) != nil {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	return b.Roles
}

func TestRolesByEmailAndGroup(t *testing.T) {
	e := newEnv(t, nil)
	e.gv.Members["admins@example.com|carol@example.com"] = true
	e.gv.Members["auditors@example.com|dave@example.com"] = true
	for email, want := range map[string][]domain.Role{
		"alice@example.com": {domain.RoleRequester},
		"root@example.com":  {domain.RoleAdmin},
		"aud@example.com":   {domain.RoleAuditor},
		"carol@example.com": {domain.RoleAdmin},
		"dave@example.com":  {domain.RoleAuditor},
	} {
		e.fa.id = &oidc.Identity{Subject: "sub-" + email, Email: email, Connector: "google"}
		got := roles(t, e, e.mustLogin())
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s roles = %v, want %v", email, got, want)
		}
	}
}

func TestDirectoryErrorDropsPrivilegeKeepsRequester(t *testing.T) {
	e := newEnv(t, nil)
	e.fa.id = &oidc.Identity{Subject: "sub-carol", Email: "carol@example.com", Connector: "google"}
	e.gv.Members["admins@example.com|carol@example.com"] = true
	e.gv.Members["eng@example.com|carol@example.com"] = true
	sc := e.mustLogin()
	if r := roles(t, e, sc); !slices.Contains(r, domain.RoleAdmin) {
		t.Fatalf("roles %v", r)
	}
	e.now = e.now.Add(2 * time.Minute) // past group cache TTL: re-verification due
	e.gv.Err = errors.New("directory 503")
	r := roles(t, e, sc)
	if slices.Contains(r, domain.RoleAdmin) || !slices.Contains(r, domain.RoleRequester) {
		t.Errorf("after outage roles = %v, want requester only", r)
	}
	// the downgrade is persisted, not just per-request
	var stored []string
	if err := e.st.Pool.QueryRow(context.Background(), "SELECT roles FROM sessions").Scan(&stored); err != nil || slices.Contains(stored, "admin") {
		t.Errorf("stored roles %v %v", stored, err)
	}
	// beyond StaleGrace the requester-by-group right is gone too: session ends
	e.now = e.now.Add(3 * time.Hour)
	if w := e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil); w.Code != 401 {
		t.Errorf("no verifiable allow after grace: %d", w.Code)
	}
}

func TestGroupRemovalAppliedOnRefresh(t *testing.T) {
	e := newEnv(t, nil)
	e.fa.id = &oidc.Identity{Subject: "sub-carol", Email: "carol@example.com", Connector: "google"}
	e.gv.Members["admins@example.com|carol@example.com"] = true
	e.gv.Members["eng@example.com|carol@example.com"] = true
	sc := e.mustLogin()
	e.gv.Members["admins@example.com|carol@example.com"] = false
	e.now = e.now.Add(2 * time.Minute)
	if r := roles(t, e, sc); slices.Contains(r, domain.RoleAdmin) {
		t.Errorf("removed from group but still %v", r)
	}
	e.gv.Members["eng@example.com|carol@example.com"] = false
	e.now = e.now.Add(2 * time.Minute)
	if w := e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil); w.Code != 401 {
		t.Errorf("removed from every allowed group: %d", w.Code)
	}
}

func TestPrincipalCarriesVerifiedGroups(t *testing.T) {
	e := newEnv(t, nil)
	e.fa.id = &oidc.Identity{Subject: "sub-carol", Email: "carol@example.com", Connector: "google"}
	e.gv.Members["eng@example.com|carol@example.com"] = true
	sc := e.mustLogin()
	var got Principal
	h := e.m.RequireSession(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got, _ = FromContext(r.Context()) }))
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(sc)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got.Email != "carol@example.com" || !slices.Equal(got.Groups, []string{"group:eng@example.com"}) ||
		!got.GroupsVerifiedAt.Equal(e.now) || got.SessionID.String() == "" || got.IdentityID == [16]byte{} {
		t.Errorf("principal = %+v", got)
	}
}

func (f *fakeAuth) Issuer() string { return "https://dex.test" }

func assertInternalError(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	var body struct{ Code, Message string }
	if w.Code != http.StatusInternalServerError || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Code != "INTERNAL_ERROR" {
		t.Errorf("%s: want 500 INTERNAL_ERROR, got %d %s", what, w.Code, w.Body)
	}
}

// A server fault is 500 INTERNAL_ERROR, never a client error code.
func TestServerFaultsAreInternalError(t *testing.T) {
	e := newEnv(t, nil)
	sc := e.mustLogin()
	pre, state := e.loginStart("/auth/login")
	e.st.Pool.Close()
	assertInternalError(t, "session lookup", e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil))
	assertInternalError(t, "login start", e.do("GET", "/auth/login", nil, nil))
	assertInternalError(t, "callback", e.do("GET", "/auth/callback?code=x&state="+url.QueryEscape(state), []*http.Cookie{pre}, nil))
	// DB faults are logged by error class and correlation id, never error text.
	for _, line := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
		if !strings.Contains(line, `"error_class":"`) || !strings.Contains(line, `"correlation_id":"`) || strings.Contains(line, "closed pool") {
			t.Errorf("fault log line: %s", line)
		}
	}
	if n := strings.Count(e.logs.String(), `"error_class"`); n < 3 {
		t.Errorf("want the 3 faults logged, got %d: %s", n, e.logs)
	}
}

type auditRow struct {
	EntityType, Action, Reason string
	EntityID                   uuid.UUID
	ActorID                    *uuid.UUID
	Payload                    string
}

func (e *env) audits() []auditRow {
	e.t.Helper()
	rows, err := e.st.Pool.Query(context.Background(),
		"SELECT entity_type, action, reason, entity_id, actor_id, payload::text FROM audit_events ORDER BY id")
	if err != nil {
		e.t.Fatal(err)
	}
	var out []auditRow
	for rows.Next() {
		var a auditRow
		if err := rows.Scan(&a.EntityType, &a.Action, &a.Reason, &a.EntityID, &a.ActorID, &a.Payload); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func (e *env) identityID(subject string) uuid.UUID {
	e.t.Helper()
	var id uuid.UUID
	if err := e.st.Pool.QueryRow(context.Background(), "SELECT id FROM identities WHERE subject = $1", subject).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// Login, logout and every login denial are audited; denials carry a reason
// code and only hashes of the subject and email.
func TestLoginAndLogoutAudited(t *testing.T) {
	e := newEnv(t, nil)
	sc := e.mustLogin()
	if w := e.do("POST", "/auth/logout", []*http.Cookie{sc}, map[string]string{"X-CSRF-Token": e.csrf(sc)}); w.Code != 204 {
		t.Fatalf("logout = %d", w.Code)
	}
	alice := e.identityID("sub-alice")
	got := e.audits()
	if len(got) != 2 || got[0].Action != "session.login" || got[1].Action != "session.logout" {
		t.Fatalf("audits = %+v", got)
	}
	for _, a := range got {
		if a.EntityType != "identity" || a.EntityID != alice || a.ActorID == nil || *a.ActorID != alice {
			t.Errorf("audit %+v not on alice's identity chain", a)
		}
	}
	if !strings.Contains(got[0].Payload, `"requester"`) {
		t.Errorf("login audit payload lacks roles: %s", got[0].Payload)
	}
	if err := audit.VerifyChain(context.Background(), db.New(e.st.Pool), "identity", alice); err != nil {
		t.Fatal(err)
	}

	e.fa.id = &oidc.Identity{Subject: "sub-bob", Email: "bob@example.com", Connector: "google"}
	if w, _ := e.login(); w.Code != 403 {
		t.Fatalf("bob = %d", w.Code)
	}
	e.fa.err = errors.New("oidc: nonce mismatch")
	if w, _ := e.login(); w.Code != 400 {
		t.Fatalf("oidc failure = %d", w.Code)
	}
	e.fa.err = nil
	e.fa.id = &oidc.Identity{Subject: "sub-alice", Email: "alice@example.com", Connector: "google"}
	if _, err := e.st.Pool.Exec(context.Background(), "UPDATE identities SET status='disabled'"); err != nil {
		t.Fatal(err)
	}
	if w, _ := e.login(); w.Code != 403 {
		t.Fatalf("disabled = %d", w.Code)
	}
	denied := e.audits()[2:]
	want := []string{"POLICY_DENIED", "OIDC_FAILED", "IDENTITY_DISABLED"}
	if len(denied) != len(want) {
		t.Fatalf("denial audits = %+v", denied)
	}
	for i, a := range denied {
		if a.Action != "session.login.denied" || a.Reason != want[i] || a.EntityType != "login" || a.ActorID != nil {
			t.Errorf("denial %d = %+v, want reason %s", i, a, want[i])
		}
		for _, pii := range []string{"bob@", "alice@", "sub-bob", "sub-alice"} {
			if strings.Contains(a.Payload, pii) {
				t.Errorf("denial %d payload leaks %q: %s", i, pii, a.Payload)
			}
		}
	}
	if !strings.Contains(denied[0].Payload, `"email_hmac": "hmac-sha256:`) || !strings.Contains(denied[0].Payload, `"subject_hmac": "hmac-sha256:`) {
		t.Errorf("policy denial lacks keyed pseudonyms: %s", denied[0].Payload)
	}
	// ADR-0013: the pseudonym is HMAC-SHA256 under the server key, never a bare hash an
	// attacker can brute-force from a guessed email.
	unkeyed := sha256.Sum256([]byte("bob@example.com"))
	if strings.Contains(denied[0].Payload, hex.EncodeToString(unkeyed[:])) {
		t.Errorf("payload carries the unsalted hash: %s", denied[0].Payload)
	}
	mac := hmac.New(sha256.New, []byte(e.key))
	mac.Write([]byte("bob@example.com"))
	if want := hex.EncodeToString(mac.Sum(nil)); !strings.Contains(denied[0].Payload, want) {
		t.Errorf("email pseudonym is not HMAC-SHA256(key, email): %s", denied[0].Payload)
	}
}

// A policy-denied login is logged without the caller's email or subject.
func TestPolicyDeniedLoginLogRedacted(t *testing.T) {
	e := newEnv(t, nil)
	e.fa.id = &oidc.Identity{Subject: "sub-bob", Email: "bob@example.com", Connector: "google"}
	if w, _ := e.login(); w.Code != 403 {
		t.Fatalf("bob = %d", w.Code)
	}
	out := e.logs.String()
	if !strings.Contains(out, "login denied") {
		t.Fatalf("denial not logged: %q", out)
	}
	for _, pii := range []string{"bob@", "example.com", "sub-bob"} {
		if strings.Contains(out, pii) {
			t.Errorf("login log leaks %q: %s", pii, out)
		}
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// The audit append shares the session write's transaction: when it fails,
// no session is created and logout does not revoke.
func TestSessionAuditAtomic(t *testing.T) {
	e := newEnv(t, nil)
	sc := e.mustLogin()
	csrf := e.csrf(sc)
	if _, err := e.st.Pool.Exec(context.Background(), `
		CREATE FUNCTION fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$;
		CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION fail_audit();`); err != nil {
		t.Fatal(err)
	}
	if w, c := e.login(); w.Code != 500 || c != nil || e.sessionCount() != 1 {
		t.Errorf("login with failing audit: %d cookie=%v sessions=%d", w.Code, c, e.sessionCount())
	}
	assertInternalError(t, "logout with failing audit", e.do("POST", "/auth/logout", []*http.Cookie{sc}, map[string]string{"X-CSRF-Token": csrf}))
	if w := e.do("GET", "/api/v1/me", []*http.Cookie{sc}, nil); w.Code != 200 {
		t.Errorf("session revoked without its audit: %d", w.Code)
	}
}

func (e *env) principal(sc *http.Cookie) Principal {
	e.t.Helper()
	var got Principal
	h := e.m.RequireSession(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got, _ = FromContext(r.Context()) }))
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(sc)
	h.ServeHTTP(httptest.NewRecorder(), r)
	return got
}

// Codex P1 #4: a login served from the group cache carries the cached answer's
// lookup time, not the login time. Otherwise a second login just before the
// cache TTL keeps a removed admin "fresh" for almost two TTLs.
func TestCachedGroupAnswerKeepsLookupTime(t *testing.T) {
	e := newEnv(t, func(pc *authpolicy.Config, _ *Config) { pc.CacheTTL = 5 * time.Minute })
	t0 := e.now
	e.fa.id = &oidc.Identity{Subject: "sub-carol", Email: "carol@example.com", Connector: "google"}
	e.gv.Members["admins@example.com|carol@example.com"] = true
	e.gv.Members["eng@example.com|carol@example.com"] = true
	first := e.mustLogin()
	e.now = t0.Add(5*time.Minute - time.Second) // staggered second login, cache still warm
	second := e.mustLogin()
	// A session without a verification time is re-evaluated on first use; that
	// refresh is served from the same cache and must keep the t0 lookup time too.
	tok, _, err := e.m.Issue(context.Background(), db.New(e.st.Pool), e.identityID("sub-carol"), authpolicy.Decision{Allowed: true, Requester: true})
	if err != nil {
		t.Fatal(err)
	}
	refreshed := &http.Cookie{Name: CookieName(false), Value: tok} //nolint:gosec // test request cookie
	for name, sc := range map[string]*http.Cookie{"second": second, "refreshed": refreshed} {
		if p := e.principal(sc); !p.Has(domain.RoleAdmin) || !p.GroupsVerifiedAt.Equal(t0) {
			t.Fatalf("%s: roles %v verified %v, want admin verified at the t0 lookup %v", name, p.Roles, p.GroupsVerifiedAt, t0)
		}
	}
	e.gv.Members["admins@example.com|carol@example.com"] = false // removed right after
	e.now = t0.Add(5*time.Minute + time.Second)                  // underlying lookup now older than the TTL
	for name, sc := range map[string]*http.Cookie{"first": first, "second": second, "refreshed": refreshed} {
		p := e.principal(sc)
		if p.Has(domain.RoleAdmin) || e.now.Sub(p.GroupsVerifiedAt) > 5*time.Minute {
			t.Errorf("%s session after group removal: roles %v verified %v (now %v)", name, p.Roles, p.GroupsVerifiedAt, e.now)
		}
	}
}

// Codex P1 #5: a token endpoint error body (oauth2.RetrieveError carries it in
// Error()) never reaches the log; the callback logs a fixed error class.
func TestTokenExchangeFailureLogHasNoUpstreamBody(t *testing.T) {
	const secret = "upstream-diag-secret-7f3a9c" //nolint:gosec // G101: canary value the log must not contain
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth",
			"token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"error":"invalid_grant","error_description":"refresh_token=%s","error_uri":"https://idp.test/%s"}`, secret, secret)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	oc, err := oidc.New(context.Background(), oidc.Config{Issuer: srv.URL, ClientID: "leasegate",
		ClientSecret: "client-secret-xyz", RedirectURL: "https://leasegate.example.com/auth/callback"})
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, nil)
	e.m.oc = oc
	if w, c := e.login(); w.Code != http.StatusBadRequest || c != nil {
		t.Fatalf("callback with failing token endpoint: %d cookie=%v", w.Code, c)
	}
	out := e.logs.String()
	if !strings.Contains(out, "oidc login failed") || !strings.Contains(out, oidc.ErrCodeExchange.Error()) || !strings.Contains(out, `"correlation_id":"`) {
		t.Fatalf("failure not logged with its class: %q", out)
	}
	for _, leak := range []string{secret, "invalid_grant", "refresh_token", "client-secret-xyz"} {
		if strings.Contains(out, leak) {
			t.Errorf("log leaks %q: %s", leak, out)
		}
	}
}

// A browser (Accept: text/html) gets a 302 to the SPA login page with a fixed code; the reason stays in logs and audit.
func TestBrowserLoginFailuresRedirect(t *testing.T) {
	html := map[string]string{"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
	want := func(t *testing.T, what string, w *httptest.ResponseRecorder, code string) {
		t.Helper()
		if loc := w.Header().Get("Location"); w.Code != http.StatusFound || loc != "https://leasegate.example.com/login?error="+code {
			t.Errorf("%s: %d Location=%q, want 302 to /login?error=%s", what, w.Code, loc, code)
		}
		if c := cookie(w, CookieName(false)); c != nil && c.MaxAge >= 0 {
			t.Errorf("%s: session cookie issued", what)
		}
	}
	e := newEnv(t, nil)
	want(t, "no login cookie", e.do("GET", "/auth/callback?code=x&state=y", nil, html), "login_expired")
	pre, state := e.loginStart("/auth/login")
	if w := e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, html); w.Code != http.StatusFound || w.Header().Get("Location") != "/" {
		t.Fatalf("browser login: %d %q", w.Code, w.Header().Get("Location"))
	}
	want(t, "replay", e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, html), "login_expired")
	pre, state = e.loginStart("/auth/login")
	e.now = e.now.Add(11 * time.Minute)
	want(t, "expired", e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, html), "login_expired")
	pre, _ = e.loginStart("/auth/login")
	want(t, "state mismatch", e.do("GET", "/auth/callback?code=x&state=wrong", []*http.Cookie{pre}, html), "login_failed")
	e.fa.id = &oidc.Identity{Subject: "sub-bob", Email: "bob@example.com", Connector: "google"}
	pre, state = e.loginStart("/auth/login")
	want(t, "policy denied", e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, html), "not_permitted")
	if _, err := e.st.Pool.Exec(context.Background(), "UPDATE identities SET status='disabled'"); err != nil {
		t.Fatal(err)
	}
	e.fa.id = &oidc.Identity{Subject: "sub-alice", Email: "alice@example.com", Connector: "google", UpstreamSubject: "u1"}
	pre, state = e.loginStart("/auth/login")
	want(t, "disabled", e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, html), "not_permitted")
	pre, state = e.loginStart("/auth/login")
	// API clients keep the JSON contract.
	if w := e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, map[string]string{"Accept": "application/json"}); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "NOT_AUTHORIZED") {
		t.Errorf("JSON client: %d %s", w.Code, w.Body)
	}
	pre, state = e.loginStart("/auth/login")
	e.st.Pool.Close()
	want(t, "login start fault", e.do("GET", "/auth/login", nil, html), "unavailable")
	want(t, "callback fault", e.do("GET", "/auth/callback?code=x&state="+state, []*http.Cookie{pre}, html), "unavailable")
}
