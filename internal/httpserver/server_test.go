package httpserver

import (
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/arush-sal/leasegate/internal/webui"
)

var fixture = fstest.MapFS{
	"index.html":       {Data: []byte("<html>spa</html>")},
	"assets/app-1a.js": {Data: []byte("console.log(1)")},
}

func get(h http.Handler, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func body(r *httptest.ResponseRecorder) string { b, _ := io.ReadAll(r.Body); return string(b) }

// fakeAPI stands in for internal/api: it answers every /api path with a fixed body.
var fakeAPI = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "NOT_AUTHORIZED", "path": r.URL.Path})
})

// Parity: API and health bodies are byte-identical in every build mode.
func TestParityAPIAndHealth(t *testing.T) {
	h := New(Config{Version: "v", Commit: "c", UIMode: "X", API: fakeAPI})
	for path, want := range map[string]string{
		"/api/v1/version": `{"code":"NOT_AUTHORIZED","path":"/api/v1/version"}` + "\n",
		"/health/live":    `{"status":"ok"}` + "\n",
		"/health/ready":   `{"status":"ok"}` + "\n",
		"/api/v1/nope":    `{"code":"NOT_AUTHORIZED","path":"/api/v1/nope"}` + "\n",
	} {
		if got := body(get(h, "GET", path)); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	// UI-on vs UI-off: distinct handlers in every build mode (fixture), plus the real webui FS.
	ui, _ := webui.FS()
	for name, fsys := range map[string]fs.FS{"fixture": fixture, "webui": ui} {
		uiH := New(Config{Version: "v", Commit: "c", UIMode: "X", UI: fsys, API: fakeAPI})
		for _, p := range []string{"/api/v1/version", "/health/live", "/health/ready", "/api/v1/nope"} {
			a, b := get(uiH, "GET", p), get(h, "GET", p)
			if body(a) != body(b) || a.Code != b.Code || a.Header().Get("Content-Type") != b.Header().Get("Content-Type") ||
				a.Header().Get("Cache-Control") != b.Header().Get("Cache-Control") {
				t.Errorf("%s (%s) differs between UI and no-UI handlers", p, name)
			}
		}
	}
	if body(get(New(Config{UI: fixture}), "GET", "/")) == body(get(New(Config{}), "GET", "/")) {
		t.Error("fixture UI handler is indistinguishable from headless")
	}
}

func TestSPAOnlyWithUI(t *testing.T) {
	head := New(Config{})
	if r := get(head, "GET", "/"); r.Code != 404 {
		t.Errorf("headless / = %d, want 404", r.Code)
	}
	if r := get(head, "GET", "/some/route"); r.Code != 404 {
		t.Errorf("headless route = %d, want 404", r.Code)
	}
	emb := New(Config{UI: fixture})
	r := get(emb, "GET", "/")
	if r.Code != 200 || !strings.Contains(body(r), "spa") || r.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("embedded / = %d %q %v", r.Code, body(r), r.Header())
	}
	if r := get(emb, "GET", "/requests/42"); r.Code != 200 || !strings.Contains(body(r), "spa") {
		t.Errorf("SPA fallback = %d", r.Code)
	}
	r = get(emb, "GET", "/assets/app-1a.js")
	if r.Code != 200 || !strings.Contains(r.Header().Get("Cache-Control"), "immutable") ||
		!strings.Contains(r.Header().Get("Content-Type"), "javascript") {
		t.Errorf("asset = %d %v", r.Code, r.Header())
	}
	if r := get(emb, "GET", "/assets/missing.js"); r.Code != 404 {
		t.Errorf("missing asset = %d, want 404", r.Code)
	}
	if r := get(emb, "POST", "/"); r.Code != 405 {
		t.Errorf("POST / = %d, want 405", r.Code)
	}
}

func TestReservedPrefixesNeverShadowed(t *testing.T) {
	emb := New(Config{UI: fixture})
	for _, p := range []string{"/api", "/api/", "/api/v1/unknown", "/api/v2/x", "/auth/login", "/auth", "/health", "/health/x", "/healthz", "/metrics", "/metrics/x"} {
		r := get(emb, "GET", p)
		if r.Code != 404 || strings.Contains(body(r), "spa") {
			t.Errorf("%s = %d %q, want 404 without SPA", p, r.Code, body(r))
		}
	}
	if ct := get(emb, "GET", "/api/v1/unknown").Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("api 404 content type = %q", ct)
	}
	if ct := get(emb, "GET", "/metrics").Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("metrics 404 content type = %q", ct)
	}
}

func TestSecurityHeaders(t *testing.T) {
	for _, p := range []string{"/", "/api/v1/version", "/health/live", "/nope"} {
		h := get(New(Config{UI: fixture}), "GET", p).Header()
		if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") ||
			!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") == "" {
			t.Errorf("%s missing security headers: %v", p, h)
		}
	}
}

// Mode reflects the build tag: with the real staged build the SPA is served only when embedded.
func TestRealBuildMode(t *testing.T) {
	ui, ok := webui.FS()
	if (webui.Mode == "embedded") != ok {
		t.Fatalf("mode %q but FS ok=%v", webui.Mode, ok)
	}
	h := New(Config{UIMode: webui.Mode, UI: ui})
	r := get(h, "GET", "/")
	if ok && (r.Code != 200 || !strings.Contains(body(r), `<div id="root">`)) {
		t.Errorf("embedded real build / = %d %q", r.Code, body(r))
	}
	if !ok && r.Code != 404 {
		t.Errorf("headless / = %d", r.Code)
	}
	if r := get(h, "GET", "/api/v1/unknown"); r.Code != 404 || strings.Contains(body(r), "root") {
		t.Errorf("api shadowed: %d", r.Code)
	}
}

// Non-canonical and encoded paths must never reach the SPA fallback for reserved prefixes.
func TestReservedPrefixCanonicalization(t *testing.T) {
	emb := New(Config{UI: fixture})
	for _, p := range []string{
		"/API/x", "/Api/v1/version", "/AUTH/login", "/Health/x", "/METRICS",
		"/%2e%2e/api/v1/version", "/.%2e/api/x", "/x/..%2fapi/v1/version", "/%2E%2E/api", "/api%2Fx", "/api%2fx/y",
		"/./api/x", "/x/../api/x",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		u, err := url.ParseRequestURI(p)
		if err != nil {
			t.Fatal(err)
		}
		req.URL = u
		emb.ServeHTTP(rec, req)
		if rec.Code == 200 || strings.Contains(body(rec), "spa") {
			t.Errorf("%s = %d %q, SPA shadowed reserved path", p, rec.Code, body(rec))
		}
	}
	// Through a real server: the mux may redirect, but never answers 200 with the SPA.
	srv := httptest.NewServer(emb)
	defer srv.Close()
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, p := range []string{"/api/../x", "/API/x", "//api/x", "/%2e%2e/api", "/api%2Fx"} {
		resp, err := cl.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		// /api/../x legitimately cleans to /x (SPA route); every other case must never serve the SPA.
		if p != "/api/../x" && resp.StatusCode == 200 && strings.Contains(string(b), "spa") {
			t.Errorf("%s served SPA", p)
		}
	}
}

func TestStaticOnlyHasNoAPI(t *testing.T) {
	h := New(Config{Version: "v", UI: fixture, StaticOnly: true})
	if r := get(h, "GET", "/api/v1/version"); r.Code != 404 || strings.Contains(body(r), `"version"`) {
		t.Errorf("static-only answered API: %d %q", r.Code, body(r))
	}
	if r := get(h, "GET", "/health/ready"); r.Code != 200 {
		t.Errorf("static-only health = %d", r.Code)
	}
	if r := get(h, "GET", "/"); r.Code != 200 || !strings.Contains(body(r), "spa") {
		t.Errorf("static-only / = %d", r.Code)
	}
}

func TestNewServerTimeouts(t *testing.T) {
	s := NewServer(":0", http.NotFoundHandler())
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 {
		t.Errorf("timeouts unset: %+v", s)
	}
}

// Without an API handler every /api path is the reserved JSON 404 (deny by default);
// the body follows the OpenAPI Error schema.
func TestNoAPIHandlerIsReserved404(t *testing.T) {
	h := New(Config{Version: "v", UI: fixture})
	for _, p := range []string{"/api/v1/version", "/api/v1/requests", "/auth/login"} {
		r := get(h, "GET", p)
		if r.Code != 404 || body(r) != `{"code":"NOT_FOUND","message":"not found"}`+"\n" {
			t.Errorf("%s = %d %q", p, r.Code, body(r))
		}
	}
}

func TestMountsAuthAndReady(t *testing.T) {
	auth := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	ready := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	h := New(Config{Auth: auth, Ready: ready, API: fakeAPI})
	if r := get(h, "GET", "/auth/login"); r.Code != http.StatusTeapot {
		t.Errorf("/auth/login = %d", r.Code)
	}
	if r := get(h, "GET", "/health/ready"); r.Code != http.StatusServiceUnavailable {
		t.Errorf("/health/ready = %d", r.Code)
	}
	// StaticOnly never mounts them.
	s := New(Config{Auth: auth, API: fakeAPI, StaticOnly: true})
	if r := get(s, "GET", "/auth/login"); r.Code != 404 {
		t.Errorf("static-only /auth = %d", r.Code)
	}
	if r := get(s, "GET", "/api/v1/me"); r.Code != 404 {
		t.Errorf("static-only /api = %d", r.Code)
	}
	if r := get(h, "GET", "/metrics"); r.Code != 404 {
		t.Errorf("/metrics on public mux = %d", r.Code)
	}
}

// GET /api/v1/meta is public: the SPA needs env and provider mode before login. No build identity.
func TestMetaIsPublic(t *testing.T) {
	h := New(Config{Version: "v", Commit: "c", Env: "dev", ProvidersMode: "mock", API: fakeAPI})
	r := get(h, "GET", "/api/v1/meta")
	if r.Code != 200 || body(r) != `{"env":"dev","providers_mode":"mock"}`+"\n" {
		t.Errorf("meta = %d %q", r.Code, body(r))
	}
	if r := get(New(Config{StaticOnly: true, API: fakeAPI}), "GET", "/api/v1/meta"); r.Code != 404 {
		t.Errorf("static-only meta = %d", r.Code)
	}
}

// A headless dev binary answers / with a pointer to the UI origin instead of a bare 404.
func TestHeadlessDevLanding(t *testing.T) {
	h := New(Config{DevLanding: "http://localhost:5173"})
	r := get(h, "GET", "/")
	if r.Code != 200 || !strings.Contains(body(r), `href="http://localhost:5173"`) || !strings.HasPrefix(r.Header().Get("Content-Type"), "text/html") {
		t.Errorf("dev landing = %d %q %v", r.Code, body(r), r.Header())
	}
	if r := get(h, "GET", "/requests"); r.Code != 404 {
		t.Errorf("dev landing on /requests = %d", r.Code)
	}
	if r := get(New(Config{DevLanding: "http://x", UI: fixture}), "GET", "/"); !strings.Contains(body(r), "spa") {
		t.Errorf("embedded UI must win over the landing: %q", body(r))
	}
}

// HSTS outside dev only: dev serves plain http on localhost, where a pinned HSTS entry would break other local apps.
func TestHSTSOutsideDev(t *testing.T) {
	for env, want := range map[string]bool{"dev": false, "staging": true, "production": true, "": true} {
		got := get(New(Config{Env: env, UI: fixture}), "GET", "/health/live").Header().Get("Strict-Transport-Security")
		if (got == "max-age=31536000; includeSubDomains") != want {
			t.Errorf("env %q: Strict-Transport-Security = %q", env, got)
		}
	}
}
