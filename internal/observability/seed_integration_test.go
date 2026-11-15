//go:build integration

package observability_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/auth"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

// The dev seed must exercise every ownership class through the real guard store, and be re-runnable.
func TestDevSeedClassification(t *testing.T) {
	pool := pgtest.Migrated(t)
	sql, err := os.ReadFile("../../tests/fixtures/dev/seed.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 { // idempotent; a re-run refreshes stale evidence and restores tag_protected (flipped to stale/wrong values first)
		if i == 1 {
			if _, err := pool.Exec(context.Background(), `UPDATE protected_resources SET observed_at = now() - interval '48 hours', tag_protected = NOT tag_protected`); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := pool.Exec(context.Background(), string(sql)); err != nil {
			t.Fatal(err)
		}
	}
	gs := postgres.NewGuardStore(db.New(pool))
	want := map[string]guard.TerraformStatus{
		"mock:resource/dev-readers":       guard.ConfirmedNonTerraform,
		"mock:resource/alice-dev":         guard.ConfirmedNonTerraform,
		"mock:resource/prod-admins":       guard.ProtectedTerraform, // tag wins over MANAGEABLE
		"mock:resource/unreviewed":        guard.Unknown,            // discovered, never selected
		"mock:edge/alice-dev:dev-readers": guard.ConfirmedNonTerraform,
		"mock:edge/alice-dev:prod-admins": guard.ProtectedTerraform, // worst parent
	}
	for k, st := range want {
		e, ok, err := gs.TerraformEvidence(context.Background(), k)
		if err != nil || !ok || e.Status != st {
			t.Errorf("%s: status=%v ok=%v err=%v, want %v", k, e.Status, ok, err, st)
		}
		if st != guard.Unknown && time.Since(e.VerifiedAt) > time.Minute {
			t.Errorf("%s: evidence verified %v ago, the re-run must refresh it", k, time.Since(e.VerifiedAt))
		}
	}
	var scopes int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM approved_provider_scopes WHERE provider='mock' AND status='approved' AND protect_tag_key<>''`).Scan(&scopes); err != nil || scopes != 1 {
		t.Errorf("scopes=%d err=%v", scopes, err)
	}
}

// The dev directory loads through the real static verifier and grants the
// dev roles that scripts/dev.sh configures (alice admin + approver, bob not).
func TestDevGroupsJSONParses(t *testing.T) {
	var cfg config.Config
	cfg.Env, cfg.Directory.Mode, cfg.Directory.StaticFile = config.EnvDev, "static", "../../tests/fixtures/dev/groups.json"
	gv, err := auth.NewGroupVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		group, email string
		want         bool
	}{
		{"group:platform-approvers@example.com", "alice@example.com", true},
		{"group:admins@example.com", "alice@example.com", true},
		{"group:engineers@example.com", "bob@example.com", true},
		{"group:platform-approvers@example.com", "bob@example.com", false},
		{"group:auditors@example.com", "carol@example.com", true},
	} {
		if ok, err := gv.IsMember(context.Background(), c.group, c.email); err != nil || ok != c.want {
			t.Errorf("%s in %s = %v %v, want %v", c.email, c.group, ok, err, c.want)
		}
	}
}
