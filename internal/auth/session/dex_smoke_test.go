//go:build integration && dexsmoke

package session_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/auth"
	"github.com/arush-sal/leasegate/internal/auth/oidc"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

// Run via `make test-dex` (scripts/test-dex.sh sets DEX_ISSUER and DEX_CALLBACK_PORT).
func TestDexSessionSmoke(t *testing.T) {
	issuer, port := os.Getenv("DEX_ISSUER"), os.Getenv("DEX_CALLBACK_PORT")
	if issuer == "" || port == "" {
		t.Fatal("DEX_ISSUER and DEX_CALLBACK_PORT not set; run via scripts/test-dex.sh")
	}
	dirFile := filepath.Join(t.TempDir(), "dir.json")
	if err := os.WriteFile(dirFile, []byte(`{"eng@example.com":["alice@example.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.Env, cfg.Directory.Mode, cfg.Directory.StaticFile = "dev", "static", dirFile
	gv, err := auth.NewGroupVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}

	run := func(t *testing.T, connectors []string, user string, wantStatus int) {
		store := &postgres.Store{Pool: pgtest.Migrated(t)}
		base := "http://127.0.0.1:" + port
		pub, _ := url.Parse(base)
		oc, err := oidc.New(context.Background(), oidc.Config{Issuer: issuer, ClientID: "leasegate",
			ClientSecret: "dev-only-not-a-secret", RedirectURL: base + "/auth/callback",
			// groups is requested so Dex really emits bob's claim; LeaseGate must still ignore it.
			Scopes: []string{"email", "profile", "federated:id", "groups"}})
		if err != nil {
			t.Fatal(err)
		}
		pol := authpolicy.New(authpolicy.Config{AllowedDomains: []string{"example.com"}, AllowedConnectors: connectors,
			AllowedGroups: []string{"eng@example.com"}}, gv)
		m := session.NewManager(store, oc, pol, session.Config{IdleTTL: 30 * time.Minute, AbsoluteTTL: time.Hour, InsecureDevCookies: true}, pub, nil, nil)
		authMux := http.NewServeMux()
		m.Routes(authMux)
		// The real public handler: GET /api/v1/me is internal/api behind the session.
		mux := httpserver.New(httpserver.Config{Version: "smoke", UIMode: "headless", Auth: authMux,
			API: api.New(api.Deps{Store: store, Sessions: m, UIMode: "headless"})})
		ln, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(mux)
		srv.Listener = ln
		srv.Start()
		defer srv.Close()

		jar, _ := cookiejar.New(nil)
		hc := &http.Client{Jar: jar, Timeout: 20 * time.Second}
		resp, err := hc.Get(base + "/auth/login")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		resp, err = hc.PostForm(resp.Request.URL.String(), url.Values{"login": {user}, "password": {"password"}})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.Request.URL.Path != "/" && wantStatus == http.StatusOK {
			t.Fatalf("login ended at %s (%d)", resp.Request.URL, resp.StatusCode)
		}
		if wantStatus != http.StatusOK {
			if resp.StatusCode != wantStatus {
				t.Fatalf("callback status %d, want %d", resp.StatusCode, wantStatus)
			}
			var n int
			if err := store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions").Scan(&n); err != nil || n != 0 {
				t.Errorf("session rows for denied user: %d %v", n, err)
			}
			if r, _ := hc.Get(base + "/api/v1/me"); r.StatusCode != 401 {
				t.Errorf("me without session = %d", r.StatusCode)
			}
			return
		}
		me, err := hc.Get(base + "/api/v1/me")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = me.Body.Close() }()
		var b struct {
			Email  string
			Roles  []string
			Groups []string
		}
		if err := json.NewDecoder(me.Body).Decode(&b); err != nil || me.StatusCode != 200 || b.Email != user ||
			len(b.Groups) != 1 || b.Groups[0] != "group:eng@example.com" {
			t.Fatalf("me = %d %+v err=%v", me.StatusCode, b, err)
		}
	}
	t.Run("alice in static group gets a session", func(t *testing.T) { run(t, []string{"local"}, "alice@example.com", 200) })
	t.Run("bob forbidden: groups claim ignored", func(t *testing.T) { run(t, []string{"local"}, "bob@example.com", 403) })
	t.Run("connector local not allowed by default", func(t *testing.T) { run(t, []string{"google"}, "alice@example.com", 403) })
}
