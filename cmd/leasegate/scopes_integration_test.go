//go:build integration

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

const scopesYAML = `- provider: aws
  scope_key: "111122223333"
  protect_tag_key: leasegate-protect
  protect_tag_value: "true"
- provider: eks
  scope_key: aws/111122223333/eks/us-west-2/example-cluster
  protect_tag_key: leasegate-protect
  protect_tag_value: "true"
  eks: {allow_cluster_scope: true, allowed_policy_arns: [arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy]}
`

func TestMigrateAppliesScopesFile(t *testing.T) {
	dsn := pgtest.NewDB(t)
	devEnv(t, dsn, "http://127.0.0.1:1")
	file := filepath.Join(t.TempDir(), "scopes.yaml")
	t.Setenv("LEASEGATE_SCOPES_FILE", file)
	count := func() (n int) {
		pool, err := pgxpool.New(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM approved_provider_scopes`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// A bad file fails migrate and writes nothing.
	if err := os.WriteFile(file, []byte(scopesYAML+"  bogus: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCmd("migrate"); code != 1 || !strings.Contains(out, "bogus") {
		t.Fatalf("bad file: %d %q", code, out)
	}
	if err := os.WriteFile(file, []byte(scopesYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if code, out := runCmd("migrate"); code != 0 {
			t.Fatalf("migrate #%d: %d %q", i+1, code, out)
		}
	}
	if n := count(); n != 2 {
		t.Fatalf("scopes %d", n)
	}
}

func TestCheckParentProtected(t *testing.T) {
	const open = `{"allowed_policy_arns":["arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"],"allowed_namespaces":[],"allow_cluster_scope":true}`
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	exec := func(q string, a ...any) {
		if _, err := pool.Exec(ctx, q, a...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO identities (issuer, subject, connector_id, email) VALUES ('i','s','c','a@example.com')`)
	add := func(name string, cats, design bool) {
		key := "aws/111122223333/eks/us-west-2/" + name
		exec(`INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key, protect_tag_value, eks_config, protected_by_design, allowed_catalogs)
			VALUES ('eks', $1, 'approved', (SELECT id FROM identities LIMIT 1), now(), 'k', 'v', $2, $3, CASE WHEN $4 THEN ARRAY['catalog-item']::text[] ELSE '{}' END)`, key, open, design, cats)
		exec(`WITH r AS (INSERT INTO resources (provider, key, kind) VALUES ('eks', $1, 'resource') RETURNING id)
			INSERT INTO protected_resources (resource_id, key, source, tag_protected, observed_at, evidence_digest)
			SELECT id, $1, 'DISCOVERY_TAG', true, now(), 'sha256:x' FROM r`, key)
	}
	// Nothing registered: clean.
	if w, err := checkParentProtected(ctx, pool, true); err != nil || len(w) != 0 {
		t.Fatalf("empty: %v %v", w, err)
	}
	add("quiet", false, true) // by design, nothing requestable: silent
	if w, err := checkParentProtected(ctx, pool, true); err != nil || len(w) != 0 {
		t.Fatalf("by design: %v %v", w, err)
	}
	add("warned", false, false) // warns everywhere
	for _, prod := range []bool{true, false} {
		if w, err := checkParentProtected(ctx, pool, prod); err != nil || len(w) != 1 || !strings.Contains(w[0], "warned") {
			t.Fatalf("warn prod=%v: %v %v", prod, w, err)
		}
	}
	add("requestable", true, true) // by design but requestable: fails in production, warns elsewhere
	if _, err := checkParentProtected(ctx, pool, true); err == nil || !strings.Contains(err.Error(), "requestable") {
		t.Fatalf("production: %v", err)
	}
	if w, err := checkParentProtected(ctx, pool, false); err != nil || len(w) != 2 {
		t.Fatalf("non-production: %v %v", w, err)
	}
}

// Doctor warns (never fails: a fresh install has not discovered yet) for approved scopes without a full
// discovery pass and for scopes whose last discovery chunk failed.
func TestCheckDiscovery(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	exec := func(q string, a ...any) {
		if _, err := pool.Exec(ctx, q, a...); err != nil {
			t.Fatal(err)
		}
	}
	if w, err := checkDiscovery(ctx, pool); err != nil || len(w) != 0 {
		t.Fatalf("nothing registered: %v %v", w, err)
	}
	exec(`INSERT INTO identities (issuer, subject, connector_id, email) VALUES ('i','s','c','a@example.com')`)
	for _, key := range []string{"fresh", "done", "broken"} {
		exec(`INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key, protect_tag_value)
			VALUES ('mock', $1, 'approved', (SELECT id FROM identities LIMIT 1), now(), 'k', 'v')`, key)
	}
	exec(`INSERT INTO approved_provider_scopes (provider, scope_key) VALUES ('github', 'pending-org')`) // not approved: ignored
	exec(`INSERT INTO scope_discovery (scope_id, last_pass_completed_at) SELECT id, now() FROM approved_provider_scopes WHERE scope_key = 'done'`)
	exec(`INSERT INTO scope_discovery (scope_id, last_pass_completed_at, last_error, last_error_at)
		SELECT id, now() - interval '3 hours', 'access denied', now() FROM approved_provider_scopes WHERE scope_key = 'broken'`)
	w, err := checkDiscovery(ctx, pool)
	if err != nil || len(w) != 2 || !strings.Contains(w[0], "mock/broken") || !strings.Contains(w[0], "access denied") ||
		!strings.Contains(w[1], "mock/fresh") || !strings.Contains(w[1], "never completed") {
		t.Fatalf("warnings %q %v", w, err)
	}
}
