// Package httpserver is the minimal Phase 0 HTTP surface: version, health and the optional SPA.
package httpserver

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

// Config carries build identity and the optional UI assets (nil in headless builds).
type Config struct {
	Version, Commit, UIMode string
	UI                      fs.FS
	// StaticOnly (leasegate-web) mounts only the probe endpoints; /api and /auth fail with the reserved 404.
	StaticOnly bool
}

// NewServer returns an http.Server with the timeouts shared by every LeaseGate binary.
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Paths owned by the backend: the SPA fallback must never answer for them.
var reserved = []string{"/api", "/auth", "/health", "/healthz", "/metrics"}

// isReserved canonicalizes first (decoded path, dot segments, case) so no encoding trick
// reaches the SPA fallback for a backend-owned prefix. Fails closed: anything ambiguous matches.
func isReserved(p string) bool {
	p = strings.ToLower(path.Clean("/" + p))
	for _, r := range reserved {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

type versionInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	UI      string `json:"ui"`
}

// New returns the handler tree. API and health responses do not depend on Config.UI.
func New(c Config) http.Handler {
	mux := http.NewServeMux()
	if !c.StaticOnly {
		mux.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, versionInfo{c.Version, c.Commit, c.UIMode})
		})
	}
	ok := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
	mux.HandleFunc("GET /health/live", ok)
	mux.HandleFunc("GET /health/ready", ok) // ponytail: no dependencies yet; wire DB/Dex checks in Phase 1

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case isReserved(r.URL.Path):
			notFound(w, strings.ToLower(path.Clean("/"+r.URL.Path)))
		case c.UI == nil:
			http.NotFound(w, r)
		case r.Method != http.MethodGet && r.Method != http.MethodHead:
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		default:
			serveSPA(w, r, c.UI)
		}
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	})
}

func notFound(w http.ResponseWriter, p string) {
	if p == "/api" || strings.HasPrefix(p, "/api/") || p == "/auth" || strings.HasPrefix(p, "/auth/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "NOT_FOUND"})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("not found\n"))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func serveSPA(w http.ResponseWriter, r *http.Request, ui fs.FS) {
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	data, err := fs.ReadFile(ui, name)
	if err != nil {
		if path.Ext(name) != "" { // a missing file, not a client-side route
			http.NotFound(w, r)
			return
		}
		name = "index.html"
		if data, err = fs.ReadFile(ui, name); err != nil {
			http.NotFound(w, r)
			return
		}
	}
	if strings.HasPrefix(name, "assets/") { // Vite content-hashed filenames
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}
