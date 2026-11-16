// Package httpserver is the public HTTP surface shared by every binary: security headers, the
// probes, the optional SPA, and the mount points for the API (/api/) and auth (/auth/) handlers.
package httpserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

// Config carries build identity, the optional UI assets (nil in headless builds) and the backend handlers.
type Config struct {
	Version, Commit, UIMode string
	UI                      fs.FS
	// StaticOnly (leasegate-web) mounts only the probe endpoints; /api and /auth fail with the reserved 404.
	StaticOnly bool
	// API serves /api/ (internal/api, authenticated); Auth serves /auth/ (session manager). Nil = reserved 404.
	API, Auth http.Handler
	// Ready replaces the default always-ok readiness probe (observability.Health.Ready).
	Ready http.Handler
	// Env and ProvidersMode are served unauthenticated at GET /api/v1/meta (the SPA's login page needs them).
	Env, ProvidersMode string
	// DevLanding (dev, headless builds only) is the UI origin a bare GET / points at instead of a 404.
	DevLanding string
}

// PublicRoutes are the only unauthenticated routes (OpenAPI `security: []`).
func PublicRoutes() []string {
	return []string{"GET /health/live", "GET /health/ready", "GET /api/v1/meta"}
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

// New returns the handler tree. API and health responses do not depend on Config.UI.
// /api/v1/version moved into the API (authenticated); /metrics is never mounted here.
func New(c Config) http.Handler {
	mux := http.NewServeMux()
	if !c.StaticOnly {
		if c.API != nil {
			mux.Handle("/api/", c.API)
			mux.HandleFunc("GET /api/v1/meta", func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, http.StatusOK, map[string]string{"env": c.Env, "providers_mode": c.ProvidersMode})
			})
		}
		if c.Auth != nil {
			mux.Handle("/auth/", c.Auth)
		}
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	ready := http.Handler(ok)
	if c.Ready != nil {
		ready = c.Ready
	}
	mux.Handle("GET /health/live", ok)
	mux.Handle("GET /health/ready", ready)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case isReserved(r.URL.Path):
			notFound(w, strings.ToLower(path.Clean("/"+r.URL.Path)))
		case c.UI == nil && c.DevLanding != "" && r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			u := html.EscapeString(c.DevLanding)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = fmt.Fprintf(w, "<!doctype html><title>LeaseGate dev API</title><p>This is the headless LeaseGate API. "+
				"Open the UI at <a href=\"%s\">%s</a>.</p>\n", u, u)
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
		if c.Env != "dev" { // dev is plain http on localhost; everything else is served over https (ADR-0021)
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		mux.ServeHTTP(w, r)
	})
}

func notFound(w http.ResponseWriter, p string) {
	if p == "/api" || strings.HasPrefix(p, "/api/") || p == "/auth" || strings.HasPrefix(p, "/auth/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"code": "NOT_FOUND", "message": "not found"})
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
