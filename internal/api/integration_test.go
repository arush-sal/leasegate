//go:build integration

package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
	"github.com/arush-sal/leasegate/policies"
)

// Canonical mock keys seeded by newEnv (ADR-0012 classification).
const (
	resSafe      = "mock/s1/res/safe"       // untagged, MANAGEABLE, fresh => eligible
	resTagged    = "mock/s1/res/tagged"     // tagged AND selected MANAGEABLE => protected (tag wins)
	resUnsel     = "mock/s1/res/unselected" // untagged, never selected => unknown
	resStale     = "mock/s1/res/stale"      // untagged, MANAGEABLE, observed 25h ago => stale
	resExcluded  = "mock/s1/res/excluded"   // untagged, EXCLUDED => unknown
	edgeSafe     = resSafe + "/edge/u1"
	edgeSafe2    = resSafe + "/edge/u2"
	edgeTagged   = resTagged + "/edge/u1"
	edgeUnsel    = resUnsel + "/edge/u1"
	edgeStale    = resStale + "/edge/u1"
	edgeExcluded = resExcluded + "/edge/u1"
)

type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	h     http.Handler
	s     *fakeSessions
	ids   map[string]session.Principal
	jobs  api.JobInserter
	authz api.Authorizer
	d     api.Deps // as handed to api.New (Phase 5 Core tests)
}

type envOpt func(*api.Deps)

func withEngine(e *policy.Engine) envOpt {
	return func(d *api.Deps) { d.Authz.(*policy.Authorizer).Engine = e }
}

// countingAuthz counts policy evaluations in front of the real authorizer.
type countingAuthz struct {
	*policy.Authorizer
	evals atomic.Int32
}

func (c *countingAuthz) Authorize(ctx context.Context, a policy.Actor, r policy.Request) (policy.Decision, error) {
	c.evals.Add(1)
	return c.Authorizer.Authorize(ctx, a, r)
}

func (c *countingAuthz) AuthorizeApproval(ctx context.Context, a policy.Actor, ap policy.Approval) (policy.Decision, error) {
	c.evals.Add(1)
	return c.Authorizer.AuthorizeApproval(ctx, a, ap)
}

func withCountingAuthz(c *countingAuthz) envOpt {
	return func(d *api.Deps) { c.Authorizer = d.Authz.(*policy.Authorizer); d.Authz = c }
}

func withJobs(j api.JobInserter) envOpt { return func(d *api.Deps) { d.Jobs = j } }

func newEnv(t *testing.T, opts ...envOpt) *env {
	t.Helper()
	ctx := context.Background()
	pool := pgtest.Migrated(t)
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, pool: pool, s: newFakeSessions(), ids: map[string]session.Principal{}}
	q := db.New(pool)
	for name, roles := range map[string][]domain.Role{
		"requester":    {domain.RoleRequester},
		"requester2":   {domain.RoleRequester},
		"approver":     {domain.RoleApprover},
		"outsider":     {domain.RoleApprover}, // approver role, not in the required group
		"selfapprover": {domain.RoleRequester, domain.RoleApprover, domain.RoleSelfApprover},
		"selfnoallow":  {domain.RoleRequester, domain.RoleApprover},
		"admin":        {domain.RoleRequester, domain.RoleAdmin},
		"auditor":      {domain.RoleAuditor},
	} {
		id, err := q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: "https://dex.test", Subject: "sub-" + name,
			ConnectorID: "google", Email: name + "@example.com"})
		if err != nil {
			t.Fatal(err)
		}
		p := session.Principal{SessionID: uuid.New(), IdentityID: id.ID, Issuer: id.Issuer, Subject: id.Subject,
			Email: id.Email, Roles: roles, GroupsVerifiedAt: time.Now()}
		if name != "outsider" {
			p.Groups = []string{"group:platform-approvers@example.com"}
		}
		e.ids[name] = p
	}
	e.seedEvidence()

	ins, err := jobs.NewInsertClient(pool)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	g, err := guard.New(guard.DerivedParents{Store: postgres.NewGuardStore(q), Derive: deriveIAM}, 24*time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	d := api.Deps{
		Store: &postgres.Store{Pool: pool}, Authz: &policy.Authorizer{Engine: engine, Guard: g},
		Jobs: ins, Sessions: e.s, Now: time.Now, WritesPerMinute: 1000, DefaultDuration: 6 * time.Hour,
		BuildReview: fakeReview, Catalog: testCatalog,
	}
	for _, o := range opts {
		o(&d)
	}
	e.authz, e.jobs, e.d = d.Authz, d.Jobs, d
	e.h = publicHandler(d)
	return e
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func (e *env) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// seedEvidence writes the ADR-0012 matrix: scope with a protect tag, parent
// resources with discovery observations / admin selections, and one edge each.
func (e *env) seedEvidence() {
	admin := e.ids["admin"].IdentityID
	e.exec(`INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key, protect_tag_value)
		VALUES ('mock', 's1', 'approved', $1, now(), 'managed-by', 'terraform')`, admin)
	for key, ev := range map[string]struct {
		tagged    bool
		selection *string
		age       time.Duration
	}{
		resSafe:     {false, ptr("MANAGEABLE"), time.Minute},
		resTagged:   {true, ptr("MANAGEABLE"), time.Minute},
		resUnsel:    {false, nil, time.Minute},
		resStale:    {false, ptr("MANAGEABLE"), 25 * time.Hour},
		resExcluded: {false, ptr("EXCLUDED"), time.Minute},
	} {
		var rid uuid.UUID
		if err := e.pool.QueryRow(context.Background(), `INSERT INTO resources (provider, key, kind) VALUES ('mock', $1, 'resource') RETURNING id`, key).Scan(&rid); err != nil {
			e.t.Fatal(err)
		}
		src := "ADMIN_SELECTION"
		if ev.tagged {
			src = "DISCOVERY_TAG"
		}
		var by *uuid.UUID
		var reason *string
		var at *time.Time
		if ev.selection != nil {
			by, reason, at = &admin, ptr("reviewed"), ptr(time.Now())
		}
		e.exec(`INSERT INTO protected_resources (resource_id, key, source, tag_protected, tag_evidence, observed_at, admin_selection,
			selected_by, selection_reason, selected_at, evidence_digest) VALUES ($1, $2, $3, $4, '{}', $5, $6, $7, $8, $9, 'sha256:seed')`,
			rid, key, src, ev.tagged, time.Now().Add(-ev.age), ev.selection, by, reason, at)
	}
	for edge, parent := range map[string]string{edgeSafe: resSafe, edgeSafe2: resSafe, edgeTagged: resTagged, edgeUnsel: resUnsel,
		edgeStale: resStale, edgeExcluded: resExcluded} {
		e.exec(`INSERT INTO resources (provider, key, kind, parent_keys) VALUES ('mock', $1, 'edge', $2)`, edge, []string{parent})
	}
}

func ptr[T any](v T) *T { return &v }

func (c client) postKey(path, body, key string) resp {
	return c.do(http.MethodPost, path, body, map[string]string{"Idempotency-Key": key})
}

func (e *env) as(name string) client {
	e.t.Helper()
	p, ok := e.ids[name]
	if !ok {
		e.t.Fatalf("no principal %q", name)
	}
	return client{t: e.t, h: e.h, cookie: e.s.add(p)}
}

func requestBody(edge string, extra string) string {
	b := `{"provider":"mock","edge_key":"` + edge + `","entitlement":{"kind":"mock_edge","permission":"read"},"reason":"debug"`
	if extra != "" {
		b += "," + extra
	}
	return b + "}"
}

func (e *env) create(name, edge, extra string) map[string]any {
	e.t.Helper()
	r := e.as(name).post("/api/v1/requests", requestBody(edge, extra))
	if r.Code != http.StatusAccepted {
		e.t.Fatalf("create %s: %d %s", edge, r.Code, r.Body)
	}
	return r.json(e.t)
}

func (e *env) approve(name, requestID string, version int, extra string) resp {
	e.t.Helper()
	b := fmt.Sprintf(`{"version":%d`, version)
	if extra != "" {
		b += "," + extra
	}
	return e.as(name).post("/api/v1/requests/"+requestID+"/approve", b+"}")
}

// T-01 via the API: an allow-all policy plus a tag-protected parent is denied
// before anything is written; only the decision and the denial audit remain.
func TestT01ProtectedTargetDeniedThroughAPI(t *testing.T) {
	allowAll, err := policy.Load(context.Background(), allowAllBundle(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, withEngine(allowAll))
	r := e.as("requester").post("/api/v1/requests", requestBody(edgeTagged, ""))
	if r.Code != http.StatusForbidden || r.errCode(t) != "PROTECTED_TERRAFORM" {
		t.Fatalf("protected create = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests`) + e.count(`SELECT count(*) FROM grants`) + e.count(`SELECT count(*) FROM river_job`) +
		e.count(`SELECT count(*) FROM outbox`) + e.count(`SELECT count(*) FROM idempotency_keys`); n != 0 {
		t.Fatalf("%d lifecycle rows written for a denied request", n)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE code = 'ALLOW' AND guard_result = 'DENY' AND guard_error LIKE '%Terraform%' AND actor_id = $1`, e.ids["requester"].IdentityID); n != 1 {
		t.Fatalf("decision rows = %d, want the allow-all decision with the guard deny", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'identity' AND entity_id = $1 AND action = 'request.create.denied' AND decision_id IS NOT NULL`, e.ids["requester"].IdentityID); n != 1 {
		t.Fatalf("denial audit rows = %d", n)
	}
	// The same holds for an emergency grant onto the protected target.
	if r := e.as("admin").post("/api/v1/admin/emergency-grants", requestBody(edgeTagged, `"duration_seconds":600`)); r.Code != http.StatusForbidden || r.errCode(t) != "PROTECTED_TERRAFORM" {
		t.Fatalf("protected emergency = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants`) + e.count(`SELECT count(*) FROM river_job`); n != 0 {
		t.Fatalf("emergency wrote %d rows", n)
	}
}

func allowAllBundle() fstest.MapFS {
	m := fstest.MapFS{"leasegate/lib/schema.rego": {Data: []byte("package leasegate.lib\n\ninput_schema_version := \"" + policy.SchemaVersion + "\"\n")}}
	for _, pkg := range []string{"request", "emergency", "admin", "approval", "provision", "configuration"} {
		m["leasegate/"+pkg+"/p.rego"] = &fstest.MapFile{Data: []byte("package leasegate." + pkg + `

decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 86400, "constraints": {}, "reasons": ["allow-all"]}
`)}
	}
	return m
}

// T-02: stale, unselected, excluded and never-discovered targets are
// OWNERSHIP_UNKNOWN; a tagged target is PROTECTED_TERRAFORM even when selected.
func TestT02EvidenceClassificationThroughAPI(t *testing.T) {
	e := newEnv(t)
	for edge, want := range map[string]string{
		edgeStale:                  "OWNERSHIP_UNKNOWN",
		edgeUnsel:                  "OWNERSHIP_UNKNOWN",
		edgeExcluded:               "OWNERSHIP_UNKNOWN",
		"mock/s1/res/ghost/edge/1": "OWNERSHIP_UNKNOWN",
		edgeTagged:                 "PROTECTED_TERRAFORM",
	} {
		r := e.as("requester").post("/api/v1/requests", requestBody(edge, ""))
		if r.Code != http.StatusForbidden || r.errCode(t) != want {
			t.Errorf("%s = %d %s, want 403 %s", edge, r.Code, r.Body, want)
		}
		// The client sees the code, a fixed message and a detail naming only the blocking parent keys
		// and reason; the guard wording stays in the denial audit.
		body := r.json(t)
		if m, _ := body["message"].(string); strings.Contains(m, "mock/") || strings.Contains(m, "guard:") {
			t.Errorf("%s: message leaks guard detail: %s", edge, r.Body)
		}
		if d, _ := body["detail"].(string); strings.Contains(d, "guard:") || (edge == edgeUnsel && !strings.Contains(d, "parent mock/s1/res/unselected has no MANAGEABLE selection")) ||
			(edge == edgeTagged && !strings.Contains(d, "parent mock/s1/res/tagged carries the protect tag")) {
			t.Errorf("%s: detail %q", edge, d)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'request.create.denied' AND reason LIKE '%guard:%mock/s1/%'`); n != 5 {
		t.Fatalf("denial audits with guard detail = %d, want 5", n)
	}
	if n := e.count(`SELECT count(*) FROM requests`); n != 0 {
		t.Fatalf("%d requests stored", n)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE guard_result = 'DENY'`); n != 5 {
		t.Fatalf("denials recorded = %d, want 5", n)
	}
	// A provider that does not match the stored resource is a caller error.
	if r := e.as("requester").post("/api/v1/requests", strings.Replace(requestBody(edgeSafe, ""), `"mock"`, `"github"`, 1)); r.Code != http.StatusBadRequest {
		t.Fatalf("provider mismatch = %d %s", r.Code, r.Body)
	}
}

// Request -> approve -> PLANNED grant + one provision job; every row and the
// audit chains are written atomically; reads and the operation status agree.
func TestRequestApproveLifecycle(t *testing.T) {
	e := newEnv(t)
	created := e.create("requester", edgeSafe, "")
	reqID := created["request_id"].(string)
	if created["status"] != "PENDING_APPROVAL" || created["operation_id"] == nil ||
		created["status_url"] != "/api/v1/operations/"+created["operation_id"].(string) {
		t.Fatalf("create = %v", created)
	}
	if n := e.count(`SELECT count(*) FROM requests WHERE id = $1 AND duration_seconds = 21600 AND required_approvers = '{group:platform-approvers@example.com}' AND decision_id IS NOT NULL`, reqID); n != 1 {
		t.Fatal("request row not stored with the 6h default and the policy approvers")
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE topic = 'request.created'`); n != 1 {
		t.Fatalf("outbox create rows = %d", n)
	}

	// A requester sees only their own requests; the approver sees all.
	if r := e.as("requester2").get("/api/v1/requests/" + reqID); r.Code != http.StatusNotFound {
		t.Fatalf("other requester read = %d", r.Code)
	}
	if r := e.as("requester2").get("/api/v1/requests"); r.Code != http.StatusOK || len(r.json(t)["items"].([]any)) != 0 {
		t.Fatalf("other requester list = %d %s", r.Code, r.Body)
	}
	if r := e.as("approver").get("/api/v1/requests?status=PENDING_APPROVAL"); r.Code != http.StatusOK || len(r.json(t)["items"].([]any)) != 1 {
		t.Fatalf("approver list = %d %s", r.Code, r.Body)
	}

	if r := e.approve("approver", reqID, 2, ""); r.Code != http.StatusConflict || r.errCode(t) != "CONCURRENT_STATE_CHANGED" {
		t.Fatalf("stale version approve = %d %s", r.Code, r.Body)
	}
	if r := e.approve("approver", reqID, 1, `"approved_duration_seconds":30000`); r.Code != http.StatusForbidden || r.errCode(t) != "POLICY_DENIED" {
		t.Fatalf("approve longer than requested = %d %s", r.Code, r.Body)
	}
	r := e.approve("approver", reqID, 1, `"approved_duration_seconds":3600`)
	if r.Code != http.StatusAccepted {
		t.Fatalf("approve = %d %s", r.Code, r.Body)
	}
	ap := r.json(t)
	grantID, _ := ap["grant_id"].(string)
	if ap["status"] != "PLANNED" || grantID == "" {
		t.Fatalf("approve body = %v", ap)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND state = 'PLANNED' AND approved_duration_seconds = 3600 AND approved_diff_hash LIKE 'sha256:%'`, grantID); n != 1 {
		t.Fatal("grant not PLANNED with the approver-adjusted duration")
	}
	if n := e.count(`SELECT count(*) FROM approvals WHERE request_id = $1 AND decision = 'APPROVE' AND approver_id = $2 AND decision_id IS NOT NULL`, reqID, e.ids["approver"].IdentityID); n != 1 {
		t.Fatal("approval row missing")
	}
	if n := e.count(`SELECT count(*) FROM river_job WHERE kind = 'provision_grant' AND args->>'grant_id' = $1`, grantID); n != 1 {
		t.Fatalf("provision jobs = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE topic IN ('request.decided', 'grant.state_changed')`); n != 2 {
		t.Fatalf("outbox decision rows = %d", n)
	}
	q := db.New(e.pool)
	for typ, id := range map[string]string{"request": reqID, "grant": grantID} {
		if err := audit.VerifyChain(context.Background(), q, typ, uuid.MustParse(id)); err != nil {
			t.Fatalf("%s chain: %v", typ, err)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'request' AND entity_id = $1 AND action IN ('request.created', 'request.approved')`, reqID); n != 2 {
		t.Fatalf("request audit events = %d, want created + approved", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'request' AND entity_id = $1 AND action = 'request.approve.denied'`, reqID); n != 1 {
		t.Fatalf("over-long approval not audited: %d", n)
	}

	// Approving twice is a state conflict, not a second grant.
	if r := e.approve("approver", reqID, 2, ""); r.Code != http.StatusConflict {
		t.Fatalf("second approve = %d %s", r.Code, r.Body)
	}

	got := e.as("requester").get("/api/v1/requests/" + reqID).json(t)
	if got["status"] != "APPROVED" || got["grant_id"] != grantID || got["approval"].(map[string]any)["decision"] != "APPROVE" {
		t.Fatalf("request view = %v", got)
	}
	if g := e.as("requester").get("/api/v1/grants/" + grantID); g.Code != http.StatusOK || g.json(t)["state"] != "PLANNED" {
		t.Fatalf("grant view = %d %s", g.Code, g.Body)
	}
	if g := e.as("requester").get("/api/v1/grants"); g.Code != http.StatusOK || len(g.json(t)["items"].([]any)) != 1 {
		t.Fatalf("grant list = %d %s", g.Code, g.Body)
	}
	if g := e.as("requester2").get("/api/v1/grants/" + grantID); g.Code != http.StatusNotFound {
		t.Fatalf("other requester grant read = %d", g.Code)
	}
	op := e.as("approver").get(ap["status_url"].(string))
	if op.Code != http.StatusOK || op.json(t)["state"] != "PLANNED" || op.json(t)["operation_type"] != "request.approve" {
		t.Fatalf("operation = %d %s", op.Code, op.Body)
	}
	if op := e.as("requester2").get(ap["status_url"].(string)); op.Code != http.StatusNotFound {
		t.Fatalf("foreign operation read = %d", op.Code)
	}
}

// Idempotent replay returns the identical 202 and creates one row and one job;
// the same key with a different body is IDEMPOTENCY_CONFLICT.
func TestIdempotentReplay(t *testing.T) {
	e := newEnv(t)
	c := e.as("requester")
	key := uuid.NewString()
	a := c.postKey("/api/v1/requests", requestBody(edgeSafe, ""), key)
	b := c.postKey("/api/v1/requests", requestBody(edgeSafe, ""), key)
	if a.Code != http.StatusAccepted || b.Code != http.StatusAccepted || string(a.Body) != string(b.Body) {
		t.Fatalf("replay differs: %d %s / %d %s", a.Code, a.Body, b.Code, b.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests`); n != 1 {
		t.Fatalf("replay created %d requests", n)
	}
	if r := c.postKey("/api/v1/requests", requestBody(edgeSafe2, ""), key); r.Code != http.StatusConflict || r.errCode(t) != "IDEMPOTENCY_CONFLICT" {
		t.Fatalf("same key, other body = %d %s", r.Code, r.Body)
	}
	// Keys are per actor: another actor may reuse the value.
	if r := e.as("requester2").postKey("/api/v1/requests", requestBody(edgeSafe2, ""), key); r.Code != http.StatusAccepted {
		t.Fatalf("other actor same key = %d %s", r.Code, r.Body)
	}

	reqID := a.json(t)["request_id"].(string)
	akey := uuid.NewString()
	x := e.as("approver").postKey("/api/v1/requests/"+reqID+"/approve", `{"version":1}`, akey)
	y := e.as("approver").postKey("/api/v1/requests/"+reqID+"/approve", `{"version":1}`, akey)
	if x.Code != http.StatusAccepted || string(x.Body) != string(y.Body) {
		t.Fatalf("approve replay: %d %s / %d %s", x.Code, x.Body, y.Code, y.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants`) + e.count(`SELECT count(*) FROM river_job`); n != 2 {
		t.Fatalf("approve replay rows = %d, want one grant and one job", n)
	}
}

// An expired key does not replay: after expires_at the same key is a fresh
// write (new operation), even with another body, and the expired row is gone.
func TestIdempotencyKeyExpiry(t *testing.T) {
	e := newEnv(t)
	c := e.as("requester")
	key := uuid.NewString()
	a := c.postKey("/api/v1/requests", requestBody(edgeSafe, ""), key)
	if a.Code != http.StatusAccepted {
		t.Fatalf("create = %d %s", a.Code, a.Body)
	}
	e.exec(`UPDATE idempotency_keys SET expires_at = now() - interval '1 second'`)
	b := c.postKey("/api/v1/requests", requestBody(edgeSafe2, ""), key)
	if b.Code != http.StatusAccepted || b.json(t)["operation_id"] == a.json(t)["operation_id"] {
		t.Fatalf("expired key replayed or conflicted: %d %s / %s", b.Code, a.Body, b.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests`); n != 2 {
		t.Fatalf("requests = %d, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM idempotency_keys WHERE idempotency_key = $1 AND expires_at > now()`, key) +
		e.count(`SELECT count(*) FROM idempotency_keys WHERE expires_at <= now()`); n != 1 {
		t.Fatalf("idempotency rows = %d, want only the fresh one", n)
	}
	// The fresh key replays as usual.
	if r := c.postKey("/api/v1/requests", requestBody(edgeSafe2, ""), key); r.Code != http.StatusAccepted || string(r.Body) != string(b.Body) {
		t.Fatalf("fresh key replay = %d %s", r.Code, r.Body)
	}
}

// The sweep deletes only expired keys.
func TestSweepExpiredIdempotencyKeys(t *testing.T) {
	e := newEnv(t)
	for _, name := range []string{"requester", "requester2"} {
		e.as(name).post("/api/v1/requests", requestBody(edgeSafe, ""))
	}
	e.exec(`UPDATE idempotency_keys SET expires_at = now() - interval '1 second' WHERE actor_id = $1`, e.ids["requester"].IdentityID)
	n, err := db.New(e.pool).SweepExpiredIdempotencyKeys(context.Background(), time.Now())
	if err != nil || n != 1 {
		t.Fatalf("swept %d, %v; want 1", n, err)
	}
	if n := e.count(`SELECT count(*) FROM idempotency_keys WHERE actor_id = $1`, e.ids["requester2"].IdentityID); n != 1 {
		t.Fatal("live key swept")
	}
}

// T-28: unauthorized approvers and self approval without the allowlist are
// denied and audited on the request; the allowlist permits self approval.
func TestT28ApprovalAuthority(t *testing.T) {
	e := newEnv(t)
	reqID := e.create("selfnoallow", edgeSafe, "")["request_id"].(string)
	for name, want := range map[string]string{"outsider": "POLICY_DENIED", "selfnoallow": "NOT_AUTHORIZED"} {
		if r := e.approve(name, reqID, 1, ""); r.Code != http.StatusForbidden || r.errCode(t) != want {
			t.Errorf("%s approve = %d %s, want 403 %s", name, r.Code, r.Body, want)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'request' AND entity_id = $1 AND action = 'request.approve.denied'`, reqID); n != 2 {
		t.Fatalf("denial audits = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = $1 AND NOT allow`, string(policy.EntrypointApproval)); n != 2 {
		t.Fatalf("denied approval decisions = %d", n)
	}
	if err := audit.VerifyChain(context.Background(), db.New(e.pool), "request", uuid.MustParse(reqID)); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM approvals`) + e.count(`SELECT count(*) FROM grants`); n != 0 {
		t.Fatalf("denied approvals wrote %d rows", n)
	}

	own := e.create("selfapprover", edgeSafe2, "")["request_id"].(string)
	if r := e.approve("selfapprover", own, 1, ""); r.Code != http.StatusAccepted {
		t.Fatalf("allowlisted self approval = %d %s", r.Code, r.Body)
	}
}

// T-29: an emergency grant over 3600 s or onto a protected target is denied
// by OPA and by Go; both outcomes are in the decision record.
func TestT29EmergencyCaps(t *testing.T) {
	e := newEnv(t)
	admin := e.as("admin")
	if r := admin.post("/api/v1/admin/emergency-grants", requestBody(edgeSafe, `"duration_seconds":7200`)); r.Code != http.StatusForbidden || r.errCode(t) != "POLICY_DENIED" {
		t.Fatalf("7200s emergency = %d %s", r.Code, r.Body)
	}
	if r := admin.post("/api/v1/admin/emergency-grants", requestBody(edgeTagged, `"duration_seconds":3600`)); r.Code != http.StatusForbidden || r.errCode(t) != "PROTECTED_TERRAFORM" {
		t.Fatalf("TF emergency = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = $1 AND code = 'DENY' AND guard_result = 'DENY'`, string(policy.EntrypointEmergency)); n != 2 {
		t.Fatalf("emergency denials denied by both layers = %d, want 2", n)
	}
	noReason := `{"provider":"mock","edge_key":"` + edgeSafe + `","entitlement":{"kind":"mock_edge","permission":"read"},"reason":" ","duration_seconds":3600}`
	if r := admin.post("/api/v1/admin/emergency-grants", noReason); r.Code != http.StatusBadRequest {
		t.Fatalf("emergency without reason = %d %s", r.Code, r.Body)
	}
	r := admin.post("/api/v1/admin/emergency-grants", requestBody(edgeSafe, `"duration_seconds":3600`))
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "PLANNED" {
		t.Fatalf("emergency = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants g JOIN requests r ON r.id = g.request_id WHERE g.emergency AND r.emergency AND r.status = 'APPROVED' AND g.approved_duration_seconds = 3600`); n != 1 {
		t.Fatal("emergency grant not stored")
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE topic = 'emergency.created'`) + e.count(`SELECT count(*) FROM river_job WHERE kind = 'provision_grant'`); n != 2 {
		t.Fatalf("emergency outbox+job = %d", n)
	}
	// A requester-only principal never reaches the emergency path.
	if r := e.as("requester").post("/api/v1/admin/emergency-grants", requestBody(edgeSafe2, `"duration_seconds":60`)); r.Code != http.StatusForbidden {
		t.Fatalf("requester emergency = %d", r.Code)
	}
}

// ID-004: only an admin may request on behalf of another identity.
func TestOnBehalfRequiresAdmin(t *testing.T) {
	e := newEnv(t)
	other := e.ids["requester2"].IdentityID.String()
	if r := e.as("requester").post("/api/v1/requests", requestBody(edgeSafe, `"beneficiary_id":"`+other+`"`)); r.Code != http.StatusForbidden || r.errCode(t) != "NOT_AUTHORIZED" {
		t.Fatalf("on behalf by requester = %d %s", r.Code, r.Body)
	}
	if r := e.as("admin").post("/api/v1/requests", requestBody(edgeSafe, `"beneficiary_id":"`+uuid.NewString()+`"`)); r.Code != http.StatusBadRequest {
		t.Fatalf("unknown beneficiary = %d %s", r.Code, r.Body)
	}
	r := e.as("admin").post("/api/v1/requests", requestBody(edgeSafe, `"beneficiary_id":"`+other+`"`))
	if r.Code != http.StatusAccepted {
		t.Fatalf("on behalf by admin = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests WHERE beneficiary_id = $1 AND requester_id = $2`, other, e.ids["admin"].IdentityID); n != 1 {
		t.Fatal("beneficiary not stored separately")
	}
	// The beneficiary sees the request made for them.
	if g := e.as("requester2").get("/api/v1/requests/" + r.json(t)["request_id"].(string)); g.Code != http.StatusOK {
		t.Fatalf("beneficiary read = %d", g.Code)
	}
}

// FLOW-002: the rejection reason is stored and visible to the requester.
func TestRejectWithReason(t *testing.T) {
	e := newEnv(t)
	reqID := e.create("requester", edgeSafe, "")["request_id"].(string)
	r := e.as("approver").post("/api/v1/requests/"+reqID+"/reject", `{"version":1,"reason":"use the shared role"}`)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "REJECTED" {
		t.Fatalf("reject = %d %s", r.Code, r.Body)
	}
	v := e.as("requester").get("/api/v1/requests/" + reqID).json(t)
	if v["status"] != "REJECTED" || v["status_reason"] != "use the shared role" || v["approval"].(map[string]any)["rejection_reason"] != "use the shared role" {
		t.Fatalf("rejected view = %v", v)
	}
	if n := e.count(`SELECT count(*) FROM grants`); n != 0 {
		t.Fatal("rejection created a grant")
	}
}

type failingJobs struct{}

func (failingJobs) InsertTx(context.Context, pgx.Tx, river.JobArgs, *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	return nil, errors.New("injected fault after audit")
}

// One transaction: a fault after the audit append and outbox emit (job insert
// fails) leaves no approval, grant, audit, outbox, decision or idempotency row.
func TestApprovalAtomicity(t *testing.T) {
	e := newEnv(t)
	reqID := e.create("requester", edgeSafe, "")["request_id"].(string)
	before := map[string]int{}
	tables := []string{"approvals", "grants", "audit_events", "outbox", "policy_decisions", "idempotency_keys", "river_job"}
	for _, tb := range tables {
		before[tb] = e.count(`SELECT count(*) FROM ` + tb)
	}

	broken := newEnvFrom(e, withJobs(failingJobs{}))
	if r := broken.approve("approver", reqID, 1, ""); r.Code != http.StatusInternalServerError {
		t.Fatalf("faulted approve = %d %s", r.Code, r.Body)
	}
	for _, tb := range tables {
		if n := e.count(`SELECT count(*) FROM ` + tb); n != before[tb] {
			t.Errorf("%s: %d rows after rollback, want %d", tb, n, before[tb])
		}
	}
	if n := e.count(`SELECT count(*) FROM requests WHERE id = $1 AND status = 'PENDING_APPROVAL' AND version = 1`, reqID); n != 1 {
		t.Fatal("request state moved despite rollback")
	}
	// After the fault the same approval succeeds normally.
	if r := e.approve("approver", reqID, 1, ""); r.Code != http.StatusAccepted {
		t.Fatalf("approve after fault = %d %s", r.Code, r.Body)
	}
}

// newEnvFrom rebuilds the handler over e's database with different deps.
func newEnvFrom(e *env, opts ...envOpt) *env {
	d := api.Deps{Store: &postgres.Store{Pool: e.pool}, Authz: e.authz, Jobs: e.jobs, Sessions: e.s, Now: time.Now,
		WritesPerMinute: 1000, DefaultDuration: 6 * time.Hour}
	for _, o := range opts {
		o(&d)
	}
	cp := *e
	cp.h = publicHandler(d)
	return &cp
}

// OPA-003: a corrupt bundle (nil engine) fails closed with POLICY_EVALUATION_ERROR and no grant.
func TestCorruptBundleFailsClosed(t *testing.T) {
	broken, err := policy.Load(context.Background(), fstest.MapFS{"leasegate/request/p.rego": {Data: []byte("package leasegate.request\n\ndecision := {")}}, time.Second)
	if err == nil {
		t.Fatal("corrupt bundle loaded")
	}
	e := newEnv(t, withEngine(broken))
	if r := e.as("requester").post("/api/v1/requests", requestBody(edgeSafe, "")); r.Code != http.StatusServiceUnavailable || r.errCode(t) != "POLICY_EVALUATION_ERROR" {
		t.Fatalf("create with corrupt bundle = %d %s", r.Code, r.Body)
	}
	if r := e.as("admin").post("/api/v1/admin/emergency-grants", requestBody(edgeSafe, `"duration_seconds":600`)); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("emergency with corrupt bundle = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests`) + e.count(`SELECT count(*) FROM grants`) + e.count(`SELECT count(*) FROM river_job`); n != 0 {
		t.Fatalf("corrupt bundle wrote %d rows", n)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE code = 'DENY_POLICY_ERROR' AND eval_error IS NOT NULL`); n != 2 {
		t.Fatalf("policy error decisions = %d", n)
	}
}

// activate forces a grant to ACTIVE over a broker-owned removable assignment,
// standing in for the worker (W3) so the revoke paths can be exercised.
func (e *env) activate(grantID, edge string) {
	e.exec(`UPDATE grants SET state = 'ACTIVE', version = version + 1, activated_at = now(),
		expires_at = now() + make_interval(secs => approved_duration_seconds) WHERE id = $1`, grantID)
	e.exec(`INSERT INTO provider_assignments (provider, edge_key, broker_created, state, removable, owned_since, verified_at)
		VALUES ('mock', $1, true, 'PRESENT_VERIFIED', true, now(), now())`, edge)
}

func (e *env) approvedGrant(edge string) (reqID, grantID string) {
	e.t.Helper()
	reqID = e.create("requester", edge, "")["request_id"].(string)
	r := e.approve("approver", reqID, 1, "")
	if r.Code != http.StatusAccepted {
		e.t.Fatalf("approve: %d %s", r.Code, r.Body)
	}
	return reqID, r.json(e.t)["grant_id"].(string)
}

// FLOW-004: admin early revoke needs a reason and a broker-owned edge, and records who/when/why.
func TestAdminRevoke(t *testing.T) {
	ca := &countingAuthz{}
	e := newEnv(t, withCountingAuthz(ca))
	_, grantID := e.approvedGrant(edgeSafe)
	ca.evals.Store(0) // setup evaluated create and approve
	path := "/api/v1/admin/grants/" + grantID + "/revoke"
	if r := e.as("admin").post(path, `{"version":1,"reason":"offboarding"}`); r.Code != http.StatusConflict || r.errCode(t) != "CONCURRENT_STATE_CHANGED" {
		t.Fatalf("revoke non-active = %d %s", r.Code, r.Body)
	} else {
		// An illegal transition is a fixed client message: no wrapped domain error, no state names.
		for _, leak := range []string{"domain:", "PLANNED", "PREFLIGHT", "PROVISIONING", "INVITED", "VERIFYING", "ACTIVE", "REVOKING", "REVOKED", "illegal"} {
			if strings.Contains(string(r.Body), leak) {
				t.Fatalf("409 body leaks %q: %s", leak, r.Body)
			}
		}
	}
	e.activate(grantID, edgeSafe)
	// A stale version on an ACTIVE grant is refused before policy: no state
	// change, decision or job.
	if r := e.as("admin").post(path, `{"version":1,"reason":"offboarding"}`); r.Code != http.StatusConflict || r.errCode(t) != "CONCURRENT_STATE_CHANGED" {
		t.Fatalf("revoke with stale version = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND state = 'ACTIVE' AND version = 2`, grantID); n != 1 {
		t.Fatal("stale-version revoke changed the grant")
	}
	if n := e.count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant'`) +
		e.count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = $1`, string(policy.EntrypointAdmin)); n != 0 {
		t.Fatalf("stale-version revoke left %d jobs/decisions", n)
	}
	// Precheck ordering: a non-ACTIVE grant and a stale version refuse before any policy evaluation.
	if n := ca.evals.Load(); n != 0 {
		t.Fatalf("refused revokes evaluated policy %d times", n)
	}
	// A blank reason passes the precheck and is refused by policy itself: exactly one evaluation.
	if r := e.as("admin").post(path, `{"version":2,"reason":" "}`); r.Code != http.StatusBadRequest {
		t.Fatalf("revoke without reason = %d %s", r.Code, r.Body)
	}
	if n := ca.evals.Load(); n != 1 {
		t.Fatalf("blank-reason revoke evaluated policy %d times, want 1", n)
	}
	ca.evals.Store(0)
	r := e.as("admin").post(path, `{"version":2,"reason":"offboarding"}`)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "REVOKING" {
		t.Fatalf("admin revoke = %d %s", r.Code, r.Body)
	}
	if n := ca.evals.Load(); n != 1 {
		t.Fatalf("accepted revoke evaluated policy %d times, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND state = 'REVOKING' AND reason_code = 'ADMIN_REVOKED'
		AND early_revoked_by = $2 AND early_revoke_reason = 'offboarding' AND early_revoked_at IS NOT NULL`, grantID, e.ids["admin"].IdentityID); n != 1 {
		t.Fatal("early revoke not recorded")
	}
	if n := e.count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant' AND args->>'op' = 'admin_revoke'`); n != 1 {
		t.Fatal("revoke job missing")
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = $1 AND allow AND guard_result = 'PASS'`, string(policy.EntrypointAdmin)); n != 1 {
		t.Fatal("admin revoke decision missing")
	}

	// An observed (never broker-owned) edge is never revoked.
	_, g2 := e.approvedGrant(edgeSafe2)
	e.exec(`UPDATE grants SET state = 'ACTIVE', version = version + 1, activated_at = now(), expires_at = now() + make_interval(secs => approved_duration_seconds) WHERE id = $1`, g2)
	e.exec(`INSERT INTO provider_assignments (provider, edge_key, broker_created, state) VALUES ('mock', $1, false, 'OBSERVED')`, edgeSafe2)
	if r := e.as("admin").post("/api/v1/admin/grants/"+g2+"/revoke", `{"version":2,"reason":"x"}`); r.Code != http.StatusConflict || r.errCode(t) != "REVOKE_UNSAFE" {
		t.Fatalf("revoke observed edge = %d %s", r.Code, r.Body)
	}
}

func TestSurrenderAndCancel(t *testing.T) {
	e := newEnv(t)
	_, grantID := e.approvedGrant(edgeSafe)
	if r := e.as("requester").post("/api/v1/grants/"+grantID+"/surrender", `{"version":1}`); r.Code != http.StatusConflict {
		t.Fatalf("surrender PLANNED = %d %s", r.Code, r.Body)
	}
	e.activate(grantID, edgeSafe)
	if r := e.as("requester2").post("/api/v1/grants/"+grantID+"/surrender", `{"version":2}`); r.Code != http.StatusNotFound {
		t.Fatalf("foreign surrender = %d", r.Code)
	}
	r := e.as("requester").post("/api/v1/grants/"+grantID+"/surrender", `{"version":2}`)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "REVOKING" {
		t.Fatalf("surrender = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND reason_code = 'SURRENDERED'`, grantID) +
		e.count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant' AND args->>'op' = 'surrender'`); n != 2 {
		t.Fatal("surrender not recorded")
	}

	// Cancel a pending request; cancel an approved request cascades to its PLANNED grant.
	pending := e.create("requester", edgeSafe2, "")["request_id"].(string)
	if r := e.as("requester2").post("/api/v1/requests/"+pending+"/cancel", `{"version":1}`); r.Code != http.StatusNotFound {
		t.Fatalf("foreign cancel = %d", r.Code)
	}
	if r := e.as("requester").post("/api/v1/requests/"+pending+"/cancel", `{"version":1}`); r.Code != http.StatusAccepted || r.json(t)["status"] != "CANCELLED" {
		t.Fatalf("cancel pending = %d %s", r.Code, r.Body)
	}
	reqID := e.create("requester", edgeSafe2, "")["request_id"].(string)
	ap := e.approve("approver", reqID, 1, "").json(t)
	r = e.as("admin").post("/api/v1/requests/"+reqID+"/cancel", `{"version":2}`)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "CANCELLED" {
		t.Fatalf("admin cancel approved = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND state = 'CANCELLED' AND reason_code = 'REQUESTER_CANCELLED'`, ap["grant_id"]); n != 1 {
		t.Fatal("grant not cancelled with the request")
	}
	if err := audit.VerifyChain(context.Background(), db.New(e.pool), "grant", uuid.MustParse(ap["grant_id"].(string))); err != nil {
		t.Fatal(err)
	}
}

// CORE-004: the audit log is role-scoped and cursor paged.
func TestAuditReadPaging(t *testing.T) {
	e := newEnv(t)
	for _, edge := range []string{edgeSafe, edgeSafe2} {
		e.create("requester", edge, "")
	}
	if r := e.as("requester").get("/api/v1/audit"); r.Code != http.StatusForbidden {
		t.Fatalf("requester audit = %d", r.Code)
	}
	page := e.as("auditor").get("/api/v1/audit?limit=1&entity_type=request")
	m := page.json(t)
	if page.Code != http.StatusOK || len(m["items"].([]any)) != 1 || m["next_cursor"] == nil {
		t.Fatalf("audit page 1 = %d %s", page.Code, page.Body)
	}
	page2 := e.as("admin").get("/api/v1/audit?limit=1&entity_type=request&before=" + m["next_cursor"].(string)).json(t)
	items := page2["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] == m["items"].([]any)[0].(map[string]any)["id"] {
		t.Fatalf("audit page 2 = %v", page2)
	}
	last := e.as("auditor").get("/api/v1/audit?limit=5&entity_type=request&before=" + page2["next_cursor"].(string)).json(t)
	if len(last["items"].([]any)) != 0 || last["next_cursor"] != nil {
		t.Fatalf("audit page 3 = %v", last)
	}
	if r := e.as("auditor").get("/api/v1/audit?limit=0"); r.Code != http.StatusBadRequest {
		t.Fatalf("bad limit = %d", r.Code)
	}
}
