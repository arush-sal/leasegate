//go:build integration

package scopes_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/scopes"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

const base = `
- provider: aws
  scope_key: "111122223333"
  protect_tag_key: leasegate-protect
  protect_tag_value: "true"
- provider: eks
  scope_key: aws/111122223333/eks/us-east-1/prod
  protect_tag_key: leasegate-protect
  protect_tag_value: "true"
  eks:
    allowed_policy_arns: [arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy]
    allowed_namespaces: [dev]
`

func TestApplyFile(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	run := func(raw string) (scopes.Result, error) {
		specs, sum, err := scopes.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return scopes.ApplyFile(ctx, pool, specs, sum, time.Now().UTC())
	}
	count := func(q string) (n int) {
		if err := pool.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if r, err := run(base); err != nil || r.Created != 2 {
		t.Fatalf("first: %+v %v", r, err)
	}
	const events = `SELECT count(*) FROM audit_events WHERE entity_type = 'scope' AND actor_kind = 'system' AND origin = 'config'`
	if n := count(events); n != 2 {
		t.Fatalf("events after first: %d", n)
	}
	if r, err := run(base); err != nil || r.Unchanged != 2 || r.Created+r.Updated != 0 {
		t.Fatalf("second: %+v %v", r, err)
	}
	if n := count(events); n != 2 {
		t.Fatalf("no-op wrote events: %d", n)
	}

	changed := strings.Replace(base, "allowed_namespaces: [dev]", "allowed_namespaces: [dev, qa]", 1)
	if r, err := run(changed); err != nil || r.Updated != 1 || r.Unchanged != 1 {
		t.Fatalf("change: %+v %v", r, err)
	}
	if n := count(events); n != 3 {
		t.Fatalf("change events: %d", n)
	}
	var reason string
	if err := pool.QueryRow(ctx, `SELECT reason FROM audit_events WHERE action = 'scope.updated_from_file'`).Scan(&reason); err != nil || !strings.HasPrefix(reason, "declarative scopes file sha256:") {
		t.Fatalf("reason %q %v", reason, err)
	}

	// Omitting a scope never deletes it.
	if _, err := run(base[:strings.Index(base, "- provider: eks")]); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM approved_provider_scopes`); n != 2 {
		t.Fatalf("scopes after partial file: %d", n)
	}
}

func TestApplyFileIsAtomic(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	// Valid aws scope, then an eks scope in an account that is not approved.
	raw := base[:strings.Index(base, "- provider: eks")] + `- provider: eks
  scope_key: aws/999988887777/eks/us-east-1/other
  protect_tag_key: leasegate-protect
  protect_tag_value: "true"
  eks: {allow_cluster_scope: true, allowed_policy_arns: [arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy]}
`
	specs, sum, err := scopes.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scopes.ApplyFile(ctx, pool, specs, sum, time.Now().UTC()); err == nil {
		t.Fatal("want error")
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM approved_provider_scopes) + (SELECT count(*) FROM audit_events WHERE entity_type = 'scope') + (SELECT count(*) FROM identities)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial writes: %d %v", n, err)
	}
}

func TestParentProtected(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	exec := func(q string, a ...any) {
		if _, err := pool.Exec(ctx, q, a...); err != nil {
			t.Fatal(err)
		}
	}
	const cfg = `{"allowed_policy_arns":["arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"],"allowed_namespaces":[],"allow_cluster_scope":true}`
	const noReq = `{"allowed_policy_arns":[],"allowed_namespaces":[],"allow_cluster_scope":false}`
	exec(`INSERT INTO identities (issuer, subject, connector_id, email) VALUES ('i','s','c','a@example.com')`)
	for i, c := range []struct {
		name, cfg string
		design    bool
		tagged    bool
	}{{"a", cfg, false, true}, {"b", cfg, true, true}, {"c", noReq, false, true}, {"d", noReq, true, true}, {"e", cfg, false, false}} {
		key := "aws/111122223333/eks/us-east-1/" + c.name
		exec(`INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key, protect_tag_value, eks_config, protected_by_design)
			VALUES ('eks', $1, 'approved', (SELECT id FROM identities LIMIT 1), now(), 'k', 'v', $2, $3)`, key, c.cfg, c.design)
		exec(`WITH r AS (INSERT INTO resources (provider, key, kind) VALUES ('eks', $1, 'resource') RETURNING id)
			INSERT INTO protected_resources (resource_id, key, source, tag_protected, observed_at, evidence_digest)
			SELECT id, $1, 'DISCOVERY_TAG', $2, now(), 'sha256:x' FROM r`, key, c.tagged)
		_ = i
	}
	got, err := scopes.ParentProtected(ctx, db.New(pool))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	want := map[string][3]bool{"a": {true, false, true}, "b": {true, false, false}, "c": {false, true, true}, "d": {false, false, false}} // fail, warn, gauge
	for _, f := range got {
		w := want[f.ScopeKey[len(f.ScopeKey)-1:]]
		if f.Fail() != w[0] || f.Warn() != w[1] || (f.Gauge() == 1) != w[2] {
			t.Errorf("%s: %+v", f.ScopeKey, f)
		}
	}
}
