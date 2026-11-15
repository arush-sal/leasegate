//go:build integration

package observability_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"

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
	for range 2 { // idempotent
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
	}
	var scopes int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM approved_provider_scopes WHERE provider='mock' AND status='approved' AND protect_tag_key<>''`).Scan(&scopes); err != nil || scopes != 1 {
		t.Errorf("scopes=%d err=%v", scopes, err)
	}
}

func TestDevGroupsJSONParses(t *testing.T) {
	b, err := os.ReadFile("../../tests/fixtures/dev/groups.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct{ Users map[string][]string }
	if err := json.Unmarshal(b, &g); err != nil || len(g.Users["alice@example.com"]) == 0 {
		t.Errorf("groups.json: %v %v", err, g)
	}
}
