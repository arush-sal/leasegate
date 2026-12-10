//go:build integration

package scopes_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/scopes"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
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
	const noReq = cfg // the allowlist alone never makes a scope requestable; allowed_catalogs does
	exec(`INSERT INTO identities (issuer, subject, connector_id, email) VALUES ('i','s','c','a@example.com')`)
	for i, c := range []struct {
		name, cfg string
		design    bool
		tagged    bool
		cats      bool
	}{{"a", cfg, false, true, true}, {"b", cfg, true, true, true}, {"c", noReq, false, true, false}, {"d", noReq, true, true, false}, {"e", cfg, false, false, true}} {
		key := "aws/111122223333/eks/us-east-1/" + c.name
		exec(`INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key, protect_tag_value, eks_config, protected_by_design, allowed_catalogs)
			VALUES ('eks', $1, 'approved', (SELECT id FROM identities LIMIT 1), now(), 'k', 'v', $2, $3, CASE WHEN $4 THEN ARRAY['catalog-item']::text[] ELSE '{}' END)`, key, c.cfg, c.design, c.cats)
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

func TestApplyFileSkipsUndiscoveredGitHub(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	raw := base + `- provider: github
  scope_key: github/987654
  installation_id: "12345678"
  protect_tag_key: k
  protect_tag_value: v
  github: {allowed_permissions: [read]}
`
	specs, sum, err := scopes.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	r, err := scopes.ApplyFile(ctx, pool, specs, sum, time.Now().UTC())
	if err != nil || r.Created != 2 || len(r.Skipped) != 1 || r.Skipped[0] != "github/987654" {
		t.Fatalf("%+v %v", r, err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM approved_provider_scopes WHERE provider = 'github'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("github rows %d %v", n, err)
	}
	// Once discovered pending with the installation id, the next run applies it.
	if _, err := pool.Exec(ctx, `INSERT INTO approved_provider_scopes (provider, scope_key, status, external_id) VALUES ('github', 'github/987654', 'pending', '12345678')`); err != nil {
		t.Fatal(err)
	}
	if r, err := scopes.ApplyFile(ctx, pool, specs, sum, time.Now().UTC()); err != nil || len(r.Skipped) != 0 || r.Created != 1 || r.Unchanged != 2 {
		t.Fatalf("after discovery: %+v %v", r, err)
	}
}

// Changing a scope's protect tag through the file invalidates the ownership evidence discovered with the
// old selector: a MANAGEABLE resource under the scope fails closed (EVIDENCE_STALE) until rediscovery.
func TestApplyFileProtectTagChangeStalesEvidence(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	run := func(raw string) {
		t.Helper()
		specs, sum, err := scopes.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := scopes.ApplyFile(ctx, pool, specs, sum, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	run(base)
	q := db.New(pool)
	observe := func(key string) {
		t.Helper()
		r, err := q.UpsertResource(ctx, db.UpsertResourceParams{Provider: "aws", Key: key, Kind: "resource",
			ParentKeys: []string{}, ProviderIds: []byte(`{}`), Metadata: []byte(`{"scope":"111122223333"}`)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := q.UpsertTagObservation(ctx, db.UpsertTagObservationParams{ResourceID: r.ID, Key: key,
			TagEvidence: []byte(`{}`), ObservedAt: time.Now(), EvidenceDigest: "sha256:" + key}); err != nil {
			t.Fatal(err)
		}
	}
	const key = "aws/111122223333/iam/user/bob"
	observe(key)
	if _, err := pool.Exec(ctx, `UPDATE protected_resources SET admin_selection = 'MANAGEABLE', selected_by = (SELECT id FROM identities LIMIT 1),
		selected_at = now(), selection_reason = 'reviewed' WHERE key = $1`, key); err != nil {
		t.Fatal(err)
	}
	g, err := guard.New(postgres.NewGuardStore(q), guard.MaxEvidenceTTL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.CheckResources(ctx, []string{key}); err != nil {
		t.Fatalf("before change: %v", err)
	}
	run(strings.Replace(base, `protect_tag_value: "true"`, `protect_tag_value: "yes"`, 1)) // the aws scope only
	if err := g.CheckResources(ctx, []string{key}); !errors.Is(err, guard.ErrEvidenceStale) {
		t.Fatalf("after protect tag change: want EVIDENCE_STALE, got %v", err)
	}
	observe(key) // rediscovery with the new selector
	if err := g.CheckResources(ctx, []string{key}); err != nil {
		t.Fatalf("after rediscovery: %v", err)
	}
}

func TestApplyFileRootSelection(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	q := db.New(pool)
	withSel := func(sel string) string {
		return strings.Replace(base, "scope_key: \"111122223333\"\n", "scope_key: \"111122223333\"\n  root_selection: "+sel+"\n", 1)
	}
	run := func(raw string) scopes.Result {
		t.Helper()
		specs, sum, err := scopes.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		r, err := scopes.ApplyFile(ctx, pool, specs, sum, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	count := func(q string) (n int) {
		t.Helper()
		if err := pool.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	selected := func() string {
		var s *string
		if err := pool.QueryRow(ctx, `SELECT admin_selection FROM protected_resources WHERE key = 'aws/111122223333'`).Scan(&s); err != nil {
			return "<none>"
		}
		if s == nil {
			return "<null>"
		}
		return *s
	}
	const events = `SELECT count(*) FROM audit_events WHERE action = 'resource.selected' AND actor_kind = 'system' AND origin = 'config'`

	// Not discovered yet: nothing is written, the selection is reported pending (applied by a later run).
	if r := run(withSel("manageable")); len(r.SelectionsPending) != 1 || r.SelectionsPending[0] != "aws/111122223333" || r.SelectionsApplied != 0 {
		t.Fatalf("undiscovered: %+v", r)
	}
	r, err := q.UpsertResource(ctx, db.UpsertResourceParams{Provider: "aws", Key: "aws/111122223333", Kind: "resource",
		ParentKeys: []string{}, ProviderIds: []byte(`{}`), Metadata: []byte(`{"scope":"111122223333"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.UpsertTagObservation(ctx, db.UpsertTagObservationParams{ResourceID: r.ID, Key: r.Key, TagEvidence: []byte(`{}`),
		ObservedAt: time.Now(), EvidenceDigest: "sha256:acct"}); err != nil {
		t.Fatal(err)
	}
	g, err := guard.New(postgres.NewGuardStore(q), guard.MaxEvidenceTTL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.CheckResources(ctx, []string{r.Key}); !errors.Is(err, guard.ErrOwnershipUnknown) {
		t.Fatalf("before selection: %v", err)
	}
	if res := run(withSel("manageable")); res.SelectionsApplied != 1 || len(res.SelectionsPending) != 0 || selected() != "MANAGEABLE" {
		t.Fatalf("apply: %+v sel=%s", res, selected())
	}
	if err := g.CheckResources(ctx, []string{r.Key}); err != nil {
		t.Fatalf("after selection: %v", err)
	}
	var reason string
	if err := pool.QueryRow(ctx, `SELECT reason FROM audit_events WHERE action = 'resource.selected'`).Scan(&reason); err != nil || !strings.HasPrefix(reason, "declarative scopes file sha256:") {
		t.Fatalf("reason %q %v", reason, err)
	}
	if n := count(events); n != 1 {
		t.Fatalf("events: %d", n)
	}
	// Idempotent: same selection again writes nothing; omitted leaves it alone.
	if res := run(withSel("manageable")); res.SelectionsApplied != 0 || count(events) != 1 {
		t.Fatalf("rerun: %+v events=%d", res, count(events))
	}
	if res := run(base); res.SelectionsApplied != 0 || selected() != "MANAGEABLE" || count(events) != 1 {
		t.Fatalf("omitted: %+v sel=%s", res, selected())
	}
	// A different value is applied and audited with the previous state.
	if res := run(withSel("excluded")); res.SelectionsApplied != 1 || selected() != "EXCLUDED" || count(events) != 2 {
		t.Fatalf("excluded: %+v sel=%s", res, selected())
	}
	if err := g.CheckResources(ctx, []string{r.Key}); !errors.Is(err, guard.ErrOwnershipUnknown) {
		t.Fatalf("excluded must not be eligible: %v", err)
	}
}

// Config may tighten, never loosen: excluded overrides an admin MANAGEABLE (audited as an override); manageable
// never overrides an admin EXCLUDED (one conflict audit per file sha, however many syncs).
func TestApplyFileRootSelectionAsymmetry(t *testing.T) {
	pool := pgtest.Migrated(t)
	ctx := context.Background()
	q := db.New(pool)
	withSel := func(sel string) string {
		return strings.Replace(base, "scope_key: \"111122223333\"\n", "scope_key: \"111122223333\"\n  root_selection: "+sel+"\n", 1)
	}
	run := func(raw string) scopes.Result {
		t.Helper()
		specs, sum, err := scopes.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		r, err := scopes.ApplyFile(ctx, pool, specs, sum, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	n := func(query string) (c int) {
		t.Helper()
		if err := pool.QueryRow(ctx, query).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	selected := func() string {
		var s *string
		_ = pool.QueryRow(ctx, `SELECT admin_selection FROM protected_resources WHERE key = 'aws/111122223333'`).Scan(&s)
		if s == nil {
			return "<null>"
		}
		return *s
	}
	r, err := q.UpsertResource(ctx, db.UpsertResourceParams{Provider: "aws", Key: "aws/111122223333", Kind: "resource",
		ParentKeys: []string{}, ProviderIds: []byte(`{}`), Metadata: []byte(`{"scope":"111122223333"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.UpsertTagObservation(ctx, db.UpsertTagObservationParams{ResourceID: r.ID, Key: r.Key, TagEvidence: []byte(`{}`),
		ObservedAt: time.Now(), EvidenceDigest: "sha256:acct"}); err != nil {
		t.Fatal(err)
	}
	admin, err := q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: "https://idp", Subject: "admin", ConnectorID: "x", Email: "a@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	adminSelect := func(sel string) {
		t.Helper()
		reason, now := "admin decision", time.Now()
		if _, err := q.SetAdminSelection(ctx, db.SetAdminSelectionParams{Key: r.Key, Selection: &sel, SelectedBy: &admin.ID,
			SelectionReason: &reason, SelectedAt: &now}); err != nil {
			t.Fatal(err)
		}
	}
	const conflicts = `SELECT count(*) FROM audit_events WHERE action = 'resource.selection_conflict'`
	const overrides = `SELECT count(*) FROM audit_events WHERE action = 'resource.selected' AND reason LIKE '%overrode an admin selection%'`

	// admin EXCLUDED + config manageable: kept, one conflict audit across two syncs.
	adminSelect("EXCLUDED")
	for i := range 2 {
		if res := run(withSel("manageable")); res.SelectionsApplied != 0 || len(res.SelectionConflicts) != 1 || selected() != "EXCLUDED" {
			t.Fatalf("sync %d: %+v sel=%s", i, res, selected())
		}
	}
	if c := n(conflicts); c != 1 {
		t.Fatalf("conflict audits: %d, want 1", c)
	}
	// admin MANAGEABLE + config excluded: applied, audited as an override.
	adminSelect("MANAGEABLE")
	if res := run(withSel("excluded")); res.SelectionsApplied != 1 || selected() != "EXCLUDED" || n(overrides) != 1 {
		t.Fatalf("override: %+v sel=%s overrides=%d", res, selected(), n(overrides))
	}
	// config-origin EXCLUDED + config manageable: config may change its own value; then idempotent.
	if res := run(withSel("manageable")); res.SelectionsApplied != 1 || selected() != "MANAGEABLE" {
		t.Fatalf("config-origin: %+v sel=%s", res, selected())
	}
	if res := run(withSel("manageable")); res.SelectionsApplied != 0 || len(res.SelectionConflicts) != 0 {
		t.Fatalf("idempotent: %+v", res)
	}
}
