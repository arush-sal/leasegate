package api_test

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/httpserver"
)

const cookieName = "__Host-leasegate_session"

// fakeSessions implements api.Sessions with W2's contract: no or unknown
// cookie => 401 NOT_AUTHORIZED; unsafe methods need X-CSRF-Token equal to the
// session's token ("csrf-" + cookie value).
type fakeSessions struct {
	mu sync.Mutex
	by map[string]session.Principal
}

func newFakeSessions() *fakeSessions { return &fakeSessions{by: map[string]session.Principal{}} }

// add registers p and returns its cookie value (the session ID).
func (f *fakeSessions) add(p session.Principal) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.SessionID == uuid.Nil {
		p.SessionID = uuid.New()
	}
	f.by[p.SessionID.String()] = p
	return p.SessionID.String()
}

func writeErr(w http.ResponseWriter, code int, c string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, `{"code":"`+c+`","message":"fake session"}`)
}

func (f *fakeSessions) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		f.mu.Lock()
		p, ok := f.by[valueOr(c, err)]
		f.mu.Unlock()
		if !ok {
			writeErr(w, http.StatusUnauthorized, "NOT_AUTHORIZED")
			return
		}
		next.ServeHTTP(w, r.WithContext(session.WithPrincipal(r.Context(), p)))
	})
}

func valueOr(c *http.Cookie, err error) string {
	if err != nil {
		return ""
	}
	return c.Value
}

func (f *fakeSessions) RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := session.FromContext(r.Context())
		want := "csrf-" + p.SessionID.String()
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(want)) != 1 {
			writeErr(w, http.StatusForbidden, "NOT_AUTHORIZED")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (f *fakeSessions) CSRFToken(ctx context.Context) string {
	p, _ := session.FromContext(ctx)
	return "csrf-" + p.SessionID.String()
}

// client drives the full public handler (httpserver + api) as one principal.
type client struct {
	t      *testing.T
	h      http.Handler
	cookie string
}

type resp struct {
	Code   int
	Body   []byte
	Header http.Header
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("body %q: %v", r.Body, err)
	}
	return m
}

func (r resp) errCode(t *testing.T) string {
	t.Helper()
	c, _ := r.json(t)["code"].(string)
	return c
}

func (c client) do(method, path, body string, hdr map[string]string) resp {
	c.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: c.cookie}) //nolint:gosec // G124: request-side cookie in a test
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", "csrf-"+c.cookie)
		req.Header.Set("Idempotency-Key", uuid.NewString())
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return resp{Code: rec.Code, Body: bytes.Clone(rec.Body.Bytes()), Header: rec.Header()}
}

func (c client) get(path string) resp { return c.do(http.MethodGet, path, "", nil) }

func (c client) post(path, body string) resp { return c.do(http.MethodPost, path, body, nil) }

// publicHandler mounts the API under the shared public server like serve does.
func publicHandler(d api.Deps) http.Handler {
	d.Version, d.Commit, d.UIMode = "v", "c", "headless"
	return httpserver.New(httpserver.Config{Version: "v", Commit: "c", UIMode: "headless", API: api.New(d)})
}
