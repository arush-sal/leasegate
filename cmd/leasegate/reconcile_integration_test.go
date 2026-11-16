//go:build integration

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/providers/mock"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

// reconcile --read-only (restore runbook): reads provider state and reports, but never
// writes to a provider, enqueues a job or moves a grant.
func TestReconcileReadOnly(t *testing.T) {
	dsn := pgtest.NewDB(t)
	devEnv(t, dsn, "http://127.0.0.1:1")
	state := filepath.Join(t.TempDir(), "mock.json")
	t.Setenv("LEASEGATE_PROVIDERS_MOCK_STATE_PATH", state)
	if code, out := runCmd("migrate"); code != 0 {
		t.Fatalf("migrate: %q", out)
	}
	seed, err := os.ReadFile("../../tests/fixtures/dev/seed.sql")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(context.Background(), string(seed)); err != nil {
		t.Fatal(err)
	}
	// One grant long past expiry: the write path would mark it overdue and enqueue a revoke.
	if _, err := pool.Exec(context.Background(), `WITH i AS (SELECT id FROM identities LIMIT 1),
		r AS (INSERT INTO requests (requester_id, beneficiary_id, source_channel, provider, edge_key, entitlement, scope_hash, duration_seconds, status)
		      SELECT id, id, 'web', 'mock', 'e:ro', '{}', 'h', 3600, 'APPROVED' FROM i RETURNING id)
		INSERT INTO grants (request_id, state, provider, edge_key, entitlement, approved_duration_seconds, approved_diff_hash, activated_at, expires_at)
		SELECT id, 'EXPIRED', 'mock', 'e:ro', '{}', 3600, 'd', now() - interval '3 hours', now() - interval '2 hours' FROM r`); err != nil {
		t.Fatal(err)
	}
	count := func(sql string) (n int) {
		if err := pool.QueryRow(context.Background(), sql).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if code, out := runCmd("reconcile"); code != 2 || !strings.Contains(out, "--read-only") {
		t.Fatalf("reconcile without --read-only: %d %q", code, out)
	}
	code, out := runCmd("reconcile", "--read-only")
	if code != 0 {
		t.Fatalf("reconcile --read-only: %d\n%s", code, out)
	}
	for _, want := range []string{"expired_unrevoked=1", "revoke_overdue=0", "drift_open=0", "read-only", "scopes_scanned=1", "scopes_skipped=0"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	p := mock.New(state)
	if p.Calls("Reconcile") == 0 {
		t.Error("provider state was not read")
	}
	for _, k := range []string{"Apply", "Revoke", "CancelInvitation"} {
		if n := p.Calls(k); n != 0 {
			t.Errorf("%s called %d times", k, n)
		}
	}
	if n := count(`SELECT count(*) FROM river_job`); n != 0 {
		t.Errorf("%d jobs enqueued", n)
	}
	if n := count(`SELECT count(*) FROM grants WHERE state <> 'EXPIRED' AND edge_key = 'e:ro'`); n != 0 {
		t.Error("grant state moved")
	}

	// An approved scope whose adapter is not enabled was never inspected: fail, never a silent pass.
	if _, err := pool.Exec(context.Background(), `INSERT INTO approved_provider_scopes (provider, scope_key, external_id, status, approved_by, approved_at, protect_tag_key, protect_tag_value)
		SELECT 'aws', '111122223333', '111122223333', 'approved', id, now(), 'leasegate-protect', 'true' FROM identities LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	code, out = runCmd("reconcile", "--read-only")
	if code != 1 || !strings.Contains(out, "scopes_skipped=1") || !strings.Contains(out, "aws/111122223333") {
		t.Fatalf("uncovered scope: want exit 1 naming aws/111122223333, got %d\n%s", code, out)
	}
}
