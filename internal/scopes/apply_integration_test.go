//go:build integration

package scopes_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/scopes"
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
