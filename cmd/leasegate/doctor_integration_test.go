//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

func oidcServer(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// devEnv sets a complete dev configuration for dsn.
func devEnv(t *testing.T, dsn, issuer string) {
	t.Helper()
	static := filepath.Join(t.TempDir(), "groups.json")
	if err := os.WriteFile(static, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"LEASEGATE_ENV": "dev", "LEASEGATE_DATABASE_URL": dsn, "LEASEGATE_PUBLIC_URL": "http://127.0.0.1:8080",
		"LEASEGATE_OIDC_ISSUER": issuer, "LEASEGATE_DIRECTORY_MODE": "static", "LEASEGATE_DIRECTORY_STATIC_FILE": static,
	} {
		t.Setenv(k, v)
	}
}

func runCmd(args ...string) (int, string) {
	var o, e bytes.Buffer
	code := run(args, &o, &e)
	return code, o.String() + e.String()
}

// migrate is idempotent: up twice, status at head, then the schema is usable.
func TestMigrateIdempotent(t *testing.T) {
	dsn := pgtest.NewDB(t)
	devEnv(t, dsn, "http://127.0.0.1:1")
	if code, out := runCmd("migrate", "status"); code != 0 || !strings.Contains(out, "goose 0/") || !strings.Contains(out, "river 0/") {
		t.Fatalf("status on empty db: %d %q", code, out)
	}
	// Status (doctor, migrate status) is read-only: it must not create goose's version table.
	if code, _ := runCmd("doctor"); code != 1 {
		t.Fatal("doctor passed on an empty db")
	}
	if pool, err := pgxpool.New(context.Background(), dsn); err != nil {
		t.Fatal(err)
	} else {
		var n int
		err := pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`).Scan(&n)
		pool.Close()
		if err != nil || n != 0 {
			t.Fatalf("status wrote to an empty db: %d tables (%v)", n, err)
		}
	}
	for i := range 2 {
		if code, out := runCmd("migrate"); code != 0 {
			t.Fatalf("migrate #%d: %d %q", i+1, code, out)
		}
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s, err := jobs.Status(context.Background(), pool)
	if err != nil || !s.AtHead() {
		t.Fatalf("status %v %v", s, err)
	}
	if code, out := runCmd("migrate", "status"); code != 0 || !strings.Contains(out, "at head") {
		t.Fatalf("status: %d %q", code, out)
	}
}

// doctor failure matrix: each broken dependency alone fails the run.
func TestDoctorMatrix(t *testing.T) {
	oidc := oidcServer(t)
	migrated := pgtest.NewDB(t)
	devEnv(t, migrated, oidc.URL)
	if code, out := runCmd("migrate"); code != 0 {
		t.Fatalf("migrate: %q", out)
	}
	if code, out := runCmd("doctor"); code != 0 {
		t.Fatalf("healthy doctor: %d\n%s", code, out)
	}
	bad := filepath.Join(t.TempDir(), "policy-data.yaml")
	if err := os.WriteFile(bad, []byte("approver_groups_by_provider: {aws: []}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		env  map[string]string
		want string
		set  func()
	}{
		{"db unreachable", map[string]string{"LEASEGATE_DATABASE_URL": "postgres://nobody@127.0.0.1:1/none?connect_timeout=2"}, "FAIL database", nil},
		{"migrations behind", map[string]string{"LEASEGATE_DATABASE_URL": pgtest.NewDB(t)}, "FAIL migrations", nil},
		{"oidc unreachable", map[string]string{"LEASEGATE_OIDC_ISSUER": "http://127.0.0.1:1"}, "FAIL oidc", nil},
		{"oidc issuer mismatch", map[string]string{"LEASEGATE_OIDC_ISSUER": oidc.URL + "/other"}, "FAIL oidc", nil},
		{"directory unconfigured", map[string]string{"LEASEGATE_DIRECTORY_MODE": "google"}, "FAIL directory", nil},
		{"static directory missing", map[string]string{"LEASEGATE_DIRECTORY_STATIC_FILE": "/nonexistent/groups.json"}, "FAIL directory", nil},
		{"policy digest mismatch", nil, "FAIL policy", func() { policyDigest = "sha256:stale" }},
		{"policy data with an empty rule", map[string]string{"LEASEGATE_POLICY_DATA_FILE": bad}, "FAIL policy", nil},
		{"staging without approver groups", map[string]string{"LEASEGATE_ENV": "staging"}, "FAIL policy-data: no approver groups configured", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			if c.set != nil {
				old := policyDigest
				c.set()
				defer func() { policyDigest = old }()
			}
			code, out := runCmd("doctor")
			if code != 1 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want 1 with %q:\n%s", code, c.want, out)
			}
		})
	}
}
