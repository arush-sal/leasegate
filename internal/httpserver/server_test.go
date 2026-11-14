package httpserver

import (
	"io"
	"net/http"
	"net/http/httptest"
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

// Parity: API and health bodies are byte-identical in every build mode. The version
// endpoint legitimately reports the mode, so it is compared with that value fixed.
func TestParityAPIAndHealth(t *testing.T) {
	h := New(Config{Version: "v", Commit: "c", UIMode: "X"})
	for path, want := range map[string]string{
		"/api/v1/version": `{"version":"v","commit":"c","ui":"X"}` + "\n",
		"/health/live":    `{"status":"ok"}` + "\n",
		"/health/ready":   `{"status":"ok"}` + "\n",
		"/api/v1/nope":    `{"error":"NOT_FOUND"}` + "\n",
	} {
		if got := body(get(h, "GET", path)); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	// Same through the real webui package, whichever tag is active.
	ui, _ := webui.FS()
	real := New(Config{Version: "v", Commit: "c", UIMode: "X", UI: ui})
	for _, p := range []string{"/api/v1/version", "/health/live", "/health/ready", "/api/v1/nope"} {
		if body(get(real, "GET", p)) != body(get(h, "GET", p)) {
			t.Errorf("%s differs between UI and no-UI handlers", p)
		}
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
