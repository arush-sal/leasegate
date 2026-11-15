//go:build integration

// Package riverit proves the River OSS + PostgreSQL durable-job spike
// (spec S8, CORE-006, OPS-001, T-25). Each test gets its own database.
package riverit

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"

	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/jobs"
)

const envDSN = "LEASEGATE_TEST_DATABASE_URL"

var seq int

// newDB creates an isolated database, installs River + spike schema, returns pool and DSN.
func newDB(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv(envDSN)
	if dsn == "" {
		t.Skip(envDSN + " not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	seq++
	name := fmt.Sprintf("lgt_%d_%d", os.Getpid(), seq)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	cfg, _ := pgxpool.ParseConfig(dsn)
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		admin.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)") //nolint:errcheck
		admin.Close(ctx)
	})
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, jobs.SchemaSQL); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dsn)
	u.Path = "/" + name
	return pool, u.String()
}

// fakeProvider records calls in the DB (survives process death). Idempotent via readback.
type fakeProvider struct {
	db      *pgxpool.Pool
	mu      sync.Mutex
	failFor map[string]int   // transient failures before success
	perm    map[string]error // permanent error per grant
	always  map[string]bool  // always transient-fail
	persist map[string]bool  // Revoke returns nil but the edge stays (T-26)
	order   []string
	hang    bool // write then block forever (crash simulation)
}

// Edge key == grant ID in these tests (addGrant), so per-grant maps still apply.
func (p *fakeProvider) Revoke(ctx context.Context, id string) error {
	p.mu.Lock()
	p.order = append(p.order, id)
	if err := p.perm[id]; err != nil {
		p.mu.Unlock()
		return err
	}
	if p.always[id] {
		p.mu.Unlock()
		return errors.New("503 provider unavailable")
	}
	if p.failFor[id] > 0 {
		p.failFor[id]--
		p.mu.Unlock()
		return errors.New("429 throttled")
	}
	p.mu.Unlock()
	var n int
	p.db.QueryRow(ctx, `SELECT count(*) FROM spike_provider_calls WHERE grant_id=$1 AND kind='write'`, id).Scan(&n)
	if n > 0 { // readback says already removed: no second mutation
		_, err := p.db.Exec(ctx, `INSERT INTO spike_provider_calls(grant_id,kind) VALUES($1,'readback')`, id)
		return err
	}
	if _, err := p.db.Exec(ctx, `INSERT INTO spike_provider_calls(grant_id,kind) VALUES($1,'write')`, id); err != nil {
		return err
	}
	if p.hang {
		select {} // remote write done, process dies before DB success
	}
	return nil
}

func (p *fakeProvider) VerifyRevoke(ctx context.Context, id string) (bool, error) {
	p.mu.Lock()
	persist := p.persist[id]
	p.mu.Unlock()
	var n int
	err := p.db.QueryRow(ctx, `SELECT count(*) FROM spike_provider_calls WHERE grant_id=$1 AND kind='write'`, id).Scan(&n)
	return !persist && n > 0, err
}

func (p *fakeProvider) calls(t *testing.T, id, kind string) (n int) {
	t.Helper()
	if err := p.db.QueryRow(context.Background(), `SELECT count(*) FROM spike_provider_calls WHERE grant_id=$1 AND kind=$2`, id, kind).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return
}

// fakeStore is the guard's ownership registry: every key fresh CONFIRMED_NON_TF
// and every edge broker-owned and removable, unless listed.
type fakeStore struct{ protected, notOwned map[string]bool }

func (s fakeStore) TerraformEvidence(_ context.Context, k string) (guard.Evidence, bool, error) {
	st := guard.ConfirmedNonTerraform
	if s.protected[k] {
		st = guard.ProtectedTerraform
	}
	return guard.Evidence{Status: st, VerifiedAt: time.Now().Add(-time.Minute)}, true, nil
}

func (s fakeStore) Edge(_ context.Context, k string) (guard.Edge, bool, error) {
	return guard.Edge{BrokerCreated: !s.notOwned[k], Removable: true}, true, nil
}

// EdgeParents is the store-owned canonical parent set; test grants are seeded with
// resource_keys = ['res:'||edge_key], so the canonical parent of edge k is "res:"+k.
func (s fakeStore) EdgeParents(_ context.Context, k string) ([]string, bool, error) {
	return []string{"res:" + k}, true, nil
}

func newGuard(t testing.TB, s fakeStore) *guard.Guard {
	t.Helper()
	g, err := guard.New(s, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func start(t *testing.T, c *river.Client[pgx.Tx]) {
	t.Helper()
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c.Stop(ctx) //nolint:errcheck
	})
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) time.Duration {
	t.Helper()
	t0 := time.Now()
	for time.Since(t0) < d {
		if f() {
			return time.Since(t0)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout %v waiting for %s", d, what)
	return 0
}

func str(t *testing.T, db *pgxpool.Pool, q string, args ...any) string {
	t.Helper()
	var s string
	if err := db.QueryRow(context.Background(), q, args...).Scan(&s); err != nil {
		return ""
	}
	return s
}

func addGrant(t *testing.T, db *pgxpool.Pool, id, state string, expires time.Duration) {
	t.Helper()
	if _, err := db.Exec(context.Background(), `INSERT INTO spike_grants(id,state,expires_at,edge_key,resource_keys) VALUES($1,$2,now()+$3::interval,$1,ARRAY['res:'||$1])`, id, state, expires.String()); err != nil {
		t.Fatal(err)
	}
}

func jobCount(t *testing.T, db *pgxpool.Pool) (n int) {
	t.Helper()
	db.QueryRow(context.Background(), `SELECT count(*) FROM river_job WHERE kind='revoke_grant'`).Scan(&n)
	return
}

// 1. Transactional enqueue: job and domain row commit or roll back together.
func TestTransactionalEnqueue(t *testing.T) {
	db, _ := newDB(t)
	ctx := context.Background()
	c, err := jobs.NewClient(db, jobs.Options{InsertOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	enqueue := func(id string, commit bool) {
		tx, _ := db.Begin(ctx)
		tx.Exec(ctx, `INSERT INTO spike_grants(id,state,expires_at,edge_key,resource_keys) VALUES($1,'ACTIVE',now(),$1,ARRAY['res:'||$1])`, id)
		tx.Exec(ctx, `INSERT INTO spike_outbox(grant_id,event) VALUES($1,'revoke')`, id)
		if _, err := c.InsertTx(ctx, tx, jobs.SpikeRevokeArgs{GrantID: id, Op: "revoke"}, nil); err != nil {
			t.Fatal(err)
		}
		if commit {
			err = tx.Commit(ctx)
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	enqueue("g-rollback", false)
	if n := jobCount(t, db); n != 0 {
		t.Fatalf("rollback left %d jobs", n)
	}
	if s := str(t, db, `SELECT id FROM spike_grants WHERE id='g-rollback'`); s != "" {
		t.Fatal("rollback left domain row")
	}
	enqueue("g-commit", true)
	if n := jobCount(t, db); n != 1 {
		t.Fatalf("commit: %d jobs", n)
	}
	// The committed job is durable and runs once a worker exists.
	p := &fakeProvider{db: db}
	w, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p})
	start(t, w)
	eventually(t, 10*time.Second, "grant revoked", func() bool {
		return str(t, db, `SELECT state FROM spike_grants WHERE id='g-commit'`) == jobs.StateRevoked
	})
}

// 2. Crash/restart: worker process is SIGKILLed mid-work (after the remote write,
// before DB success, T-25); a new client rescues the job and completes it without
// a second remote mutation.
func TestCrashRestartRescue(t *testing.T) {
	db, dsn := newDB(t)
	ctx := context.Background()
	addGrant(t, db, "g-crash", jobs.StateActive, -time.Minute)
	ins, _ := jobs.NewClient(db, jobs.Options{InsertOnly: true})
	if _, err := ins.Insert(ctx, jobs.SpikeRevokeArgs{GrantID: "g-crash", Op: "revoke"}, nil); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperCrashWorker$", "-test.v")
	cmd.Env = append(os.Environ(), "LG_HELPER=1", envDSN+"="+dsn)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() }) //nolint:errcheck
	p := &fakeProvider{db: db}
	eventually(t, 20*time.Second, "A picked job and wrote remotely", func() bool {
		return p.calls(t, "g-crash", "write") == 1 &&
			str(t, db, `SELECT state FROM river_job WHERE kind='revoke_grant'`) == "running"
	})
	tKill := time.Now()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait() //nolint:errcheck

	b, err := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p, JobTimeout: 2 * time.Second, RescueAfter: 3 * time.Second, Backoff: jobs.ExpBackoff(100*time.Millisecond, time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	start(t, b)
	d := eventually(t, 90*time.Second, "B completes rescued job", func() bool {
		return str(t, db, `SELECT state FROM spike_grants WHERE id='g-crash'`) == jobs.StateRevoked
	})
	t.Logf("TIMING kill->completed by client B: %v (RescueStuckJobsAfter=3s, rescuer interval fixed 30s, leader TTL ~15s)", time.Since(tKill).Round(time.Millisecond))
	_ = d
	if w, r := p.calls(t, "g-crash", "write"), p.calls(t, "g-crash", "readback"); w != 1 || r != 1 {
		t.Fatalf("writes=%d readbacks=%d, want 1/1 (no duplicate mutation)", w, r)
	}
	if a := str(t, db, `SELECT attempt::text FROM river_job WHERE kind='revoke_grant'`); a != "2" {
		t.Fatalf("attempt=%s want 2", a)
	}
}

// Helper process for TestCrashRestartRescue: client A that blocks after the remote write.
func TestHelperCrashWorker(t *testing.T) {
	if os.Getenv("LG_HELPER") != "1" {
		t.Skip("helper process")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv(envDSN))
	if err != nil {
		t.Fatal(err)
	}
	a, err := jobs.NewClient(pool, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: &fakeProvider{db: pool, hang: true}, JobTimeout: -1, RescueAfter: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(ctx); err != nil {
		t.Fatal(err)
	}
	select {}
}

// 3a. Transient failures retry with custom backoff, then succeed.
func TestRetryTransientThenSuccess(t *testing.T) {
	db, _ := newDB(t)
	addGrant(t, db, "g-retry", jobs.StateActive, -time.Minute)
	p := &fakeProvider{db: db, failFor: map[string]int{"g-retry": 2}}
	c, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p, Backoff: jobs.ExpBackoff(2*time.Second, 10*time.Second)})
	if _, err := c.Insert(context.Background(), jobs.SpikeRevokeArgs{GrantID: "g-retry", Op: "revoke"}, nil); err != nil {
		t.Fatal(err)
	}
	start(t, c)
	d := eventually(t, 60*time.Second, "revoked after retries", func() bool {
		return str(t, db, `SELECT state FROM river_job`) == "completed"
	})
	// backoff 2s then 4s (+-20%) => at least ~4.8s total
	// River's default policy would wait 1s then 16s (~17s): the upper bound makes
	// this fail if our NextRetry is not used.
	if d < 4*time.Second || d > 12*time.Second {
		t.Fatalf("finished in %v, want 4s..12s (custom backoff not honoured)", d)
	}
	t.Logf("TIMING 2 transient failures (backoff ~2s,~4s) -> success: %v", d.Round(time.Millisecond))
	if a := str(t, db, `SELECT attempt::text||'/'||state FROM river_job`); a != "3/completed" {
		t.Fatalf("job %s want 3/completed", a)
	}
}

// 3b. Permanent errors are cancelled immediately: one attempt, reason code, never BLOCKED.
func TestPermanentErrorCancels(t *testing.T) {
	db, _ := newDB(t)
	addGrant(t, db, "g-denied", jobs.StateActive, -time.Minute)
	p := &fakeProvider{db: db, perm: map[string]error{"g-denied": fmt.Errorf("AccessDenied: %w", jobs.ErrPermanent)}}
	c, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p})
	c.Insert(context.Background(), jobs.SpikeRevokeArgs{GrantID: "g-denied", Op: "revoke"}, nil) //nolint:errcheck
	start(t, c)
	eventually(t, 10*time.Second, "job cancelled", func() bool {
		return str(t, db, `SELECT state FROM river_job`) == "cancelled"
	})
	if a := str(t, db, `SELECT attempt::text FROM river_job`); a != "1" {
		t.Fatalf("attempt=%s want 1 (no retries)", a)
	}
	// Revoke permanent failure must never be BLOCKED (that is pre-activation only).
	if s := str(t, db, `SELECT state FROM spike_grants WHERE id='g-denied'`); s == jobs.StateBlocked || s == jobs.StateRevoked {
		t.Fatalf("grant state %s", s)
	}
	if r := str(t, db, `SELECT reason FROM spike_grants WHERE id='g-denied'`); r != jobs.ReasonRevokePermanent {
		t.Fatalf("reason %q", r)
	}
	// Still visible to the overdue detector once the grace elapses.
	if ids, err := jobs.MarkOverdue(context.Background(), db, time.Second); err != nil || len(ids) != 1 {
		t.Fatalf("detector ids=%v err=%v", ids, err)
	}
	// And reconcile does not re-enqueue a grant that needs human action.
	ins, _ := jobs.NewClient(db, jobs.Options{InsertOnly: true})
	if n, err := jobs.EnqueueExpired(context.Background(), db, ins); err != nil || n != 0 {
		t.Fatalf("enqueue n=%d err=%v", n, err)
	}
}

// Overdue grant + permanent error stays REVOKE_OVERDUE (spec 8.2 invariant 4).
func TestPermanentErrorKeepsOverdue(t *testing.T) {
	db, _ := newDB(t)
	addGrant(t, db, "g-od", jobs.StateOverdue, -time.Hour)
	p := &fakeProvider{db: db, perm: map[string]error{"g-od": fmt.Errorf("AccessDenied: %w", jobs.ErrPermanent)}}
	c, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p})
	c.Insert(context.Background(), jobs.SpikeRevokeArgs{GrantID: "g-od", Op: "revoke"}, nil) //nolint:errcheck
	start(t, c)
	eventually(t, 10*time.Second, "job cancelled", func() bool { return str(t, db, `SELECT state FROM river_job`) == "cancelled" })
	if s := str(t, db, `SELECT state FROM spike_grants WHERE id='g-od'`); s != jobs.StateOverdue {
		t.Fatalf("grant state %s want REVOKE_OVERDUE", s)
	}
}

// Detector errors are surfaced, not swallowed.
func TestDetectorReportsErrors(t *testing.T) {
	db, _ := newDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 8)
	db.Close() // every MarkOverdue now fails
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	jobs.RunOverdueDetector(ctx, db, time.Second, 50*time.Millisecond, nil, func(e error) { errs <- e }) //nolint:errcheck
	if len(errs) == 0 {
		t.Fatal("detector swallowed errors")
	}
}

// Sub-microsecond grace must not break the interval cast.
func TestMarkOverdueSubMicrosecondGrace(t *testing.T) {
	db, _ := newDB(t)
	addGrant(t, db, "g-sub", jobs.StateActive, -time.Minute)
	if ids, err := jobs.MarkOverdue(context.Background(), db, 500*time.Microsecond); err != nil || len(ids) != 1 {
		t.Fatalf("ids=%v err=%v", ids, err)
	}
}

// A discarded revoke job is not re-enqueued every tick and counts once per grant.
func TestDiscardedNotReenqueued(t *testing.T) {
	db, _ := newDB(t)
	ctx := context.Background()
	addGrant(t, db, "g-d", jobs.StateOverdue, -time.Hour)
	ins, _ := jobs.NewClient(db, jobs.Options{InsertOnly: true})
	if _, err := db.Exec(ctx, `INSERT INTO river_job(state,args,kind,max_attempts,attempt,finalized_at,queue,priority)
		VALUES('discarded','{"grant_id":"g-d","op":"revoke"}','revoke_grant',5,5,now(),'default',1)`); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if n, err := jobs.EnqueueExpired(ctx, db, ins); err != nil || n != 0 {
			t.Fatalf("n=%d err=%v", n, err)
		}
	}
	if n, _ := jobs.DeadLettered(ctx, db); n != 1 {
		t.Fatalf("DeadLettered=%d want 1", n)
	}
	// A second discarded row for the same grant still counts as one grant.
	if _, err := db.Exec(ctx, `INSERT INTO river_job(state,args,kind,max_attempts,attempt,finalized_at,queue,priority)
		VALUES('discarded','{"grant_id":"g-d","op":"verify"}','revoke_grant',5,5,now(),'default',1)`); err != nil {
		t.Fatal(err)
	}
	if n, _ := jobs.DeadLettered(ctx, db); n != 1 {
		t.Fatalf("DeadLettered=%d want 1 distinct grant", n)
	}
}

// 4. Duplicate events dedupe by (grant_id, op); different op or grant does not.
func TestUniqueDedupe(t *testing.T) {
	db, _ := newDB(t)
	ctx := context.Background()
	c, _ := jobs.NewClient(db, jobs.Options{InsertOnly: true})
	ins := func(id, op string) bool {
		r, err := c.Insert(ctx, jobs.SpikeRevokeArgs{GrantID: id, Op: op}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r.UniqueSkippedAsDuplicate
	}
	if ins("g1", "revoke") || !ins("g1", "revoke") || !ins("g1", "revoke") {
		t.Fatal("duplicate not skipped")
	}
	if ins("g1", "verify") || ins("g2", "revoke") {
		t.Fatal("distinct args wrongly deduped")
	}
	if n := jobCount(t, db); n != 3 {
		t.Fatalf("%d jobs want 3", n)
	}
	// Completed jobs still dedupe (default unique states include completed).
	p := &fakeProvider{db: db}
	addGrant(t, db, "g1", jobs.StateActive, -time.Minute)
	w, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p})
	start(t, w)
	eventually(t, 10*time.Second, "g1 revoked", func() bool { return str(t, db, `SELECT state FROM spike_grants WHERE id='g1'`) == jobs.StateRevoked })
	eventually(t, 10*time.Second, "job row completed", func() bool {
		return str(t, db, `SELECT state FROM river_job WHERE args->>'grant_id'='g1' AND args->>'op'='revoke'`) == "completed"
	})
	if !ins("g1", "revoke") {
		t.Fatal("duplicate after completion created a job")
	}
	if n := jobCount(t, db); n != 3 {
		t.Fatalf("%d jobs want 3", n)
	}
}

// 5a. Overdue detection is pure SQL: works with no River client alive at all.
func TestOverdueDetectorWithoutRiver(t *testing.T) {
	db, _ := newDB(t)
	ctx := context.Background()
	addGrant(t, db, "g-future", jobs.StateActive, time.Hour)
	addGrant(t, db, "g-in-grace", jobs.StateActive, -time.Second)
	addGrant(t, db, "g-overdue", jobs.StateActive, -time.Minute)
	ids, err := jobs.MarkOverdue(ctx, db, 30*time.Second)
	if err != nil || len(ids) != 1 || ids[0] != "g-overdue" {
		t.Fatalf("ids=%v err=%v", ids, err)
	}
	for id, want := range map[string]string{"g-future": jobs.StateActive, "g-in-grace": jobs.StateActive, "g-overdue": jobs.StateOverdue} {
		if got := str(t, db, `SELECT state FROM spike_grants WHERE id=$1`, id); got != want {
			t.Fatalf("%s=%s want %s", id, got, want)
		}
	}
	if jobCount(t, db) != 0 {
		t.Fatal("detector must not need the queue")
	}
}

// 5b. Full restart: no client alive while the deadline (+grace) passes. On startup
// overdue is flagged and the revoke job outranks an older low-priority job.
func TestRestartPrioritizesOverdue(t *testing.T) {
	db, _ := newDB(t)
	ctx := context.Background()
	addGrant(t, db, "g-low", jobs.StateActive, time.Hour)
	addGrant(t, db, "g-due", jobs.StateActive, 1*time.Second)
	ins, _ := jobs.NewClient(db, jobs.Options{InsertOnly: true})
	// Older, low-priority (4) job sitting in the queue.
	if _, err := ins.Insert(ctx, jobs.SpikeRevokeArgs{GrantID: "g-low", Op: "revoke"}, &river.InsertOpts{Priority: 4}); err != nil {
		t.Fatal(err)
	}
	// "All clients down": nothing runs while the deadline and grace pass.
	time.Sleep(3 * time.Second)

	overdue, n, err := jobs.Reconcile(ctx, db, ins, time.Second)
	if err != nil || len(overdue) != 1 || n != 1 {
		t.Fatalf("overdue=%v enq=%d err=%v", overdue, n, err)
	}
	if s := str(t, db, `SELECT state FROM spike_grants WHERE id='g-due'`); s != jobs.StateOverdue {
		t.Fatalf("g-due %s", s)
	}
	if pr := str(t, db, `SELECT priority::text FROM river_job WHERE args->>'grant_id'='g-due'`); pr != "1" {
		t.Fatalf("priority %s", pr)
	}
	p := &fakeProvider{db: db}
	w, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p, MaxWorkers: 1})
	start(t, w)
	eventually(t, 10*time.Second, "both done", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.order) >= 2
	})
	if p.order[0] != "g-due" {
		t.Fatalf("order %v: overdue revoke not first", p.order)
	}
}

// 5c. Periodic reconciler (River OSS PeriodicJobs, RunOnStart) revokes an expired
// grant after a restart with no manual trigger.
func TestPeriodicReconcilerRevokes(t *testing.T) {
	db, _ := newDB(t)
	addGrant(t, db, "g-exp", jobs.StateActive, -time.Minute)
	p := &fakeProvider{db: db}
	c, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p, ReconcileEvery: time.Second, Grace: time.Hour})
	start(t, c)
	d := eventually(t, 30*time.Second, "expired grant revoked by periodic job", func() bool {
		return str(t, db, `SELECT state FROM spike_grants WHERE id='g-exp'`) == jobs.StateRevoked
	})
	t.Logf("TIMING client start -> expired grant revoked via periodic reconciler: %v", d.Round(time.Millisecond))
}

// 6. Dead letter: retries exhausted => `discarded`; hook + SQL metric surface it.
func TestDeadLetter(t *testing.T) {
	db, _ := newDB(t)
	addGrant(t, db, "g-dead", jobs.StateActive, -time.Minute)
	p := &fakeProvider{db: db, always: map[string]bool{"g-dead": true}}
	var mu sync.Mutex
	var hooked []rivertype.JobRow
	c, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p, Backoff: jobs.ExpBackoff(10*time.Millisecond, 20*time.Millisecond),
		OnDeadLetter: func(j *rivertype.JobRow, _ error) { mu.Lock(); hooked = append(hooked, *j); mu.Unlock() }})
	if _, err := c.Insert(context.Background(), jobs.SpikeRevokeArgs{GrantID: "g-dead", Op: "revoke"}, &river.InsertOpts{MaxAttempts: 3}); err != nil {
		t.Fatal(err)
	}
	start(t, c)
	d := eventually(t, 60*time.Second, "job discarded", func() bool {
		n, _ := jobs.DeadLettered(context.Background(), db)
		return n == 1
	})
	t.Logf("TIMING 3 failing attempts -> discarded: %v", d.Round(time.Millisecond))
	mu.Lock()
	defer mu.Unlock()
	if len(hooked) != 1 || hooked[0].Attempt != 3 {
		t.Fatalf("hook calls %+v", hooked)
	}
	if s := str(t, db, `SELECT state FROM river_job`); s != "discarded" {
		t.Fatal(s)
	}
	// Grant is NOT silently marked revoked; the pure-SQL detector still escalates it.
	if s := str(t, db, `SELECT state FROM spike_grants WHERE id='g-dead'`); !strings.EqualFold(s, jobs.StateActive) {
		t.Fatalf("grant state %s", s)
	}
	if ids, err := jobs.MarkOverdue(context.Background(), db, time.Second); err != nil || len(ids) != 1 {
		t.Fatalf("detector ids=%v err=%v", ids, err)
	}
	if s := str(t, db, `SELECT state FROM spike_grants WHERE id='g-dead'`); s != jobs.StateOverdue {
		t.Fatalf("grant state %s want REVOKE_OVERDUE", s)
	}
	ins, _ := jobs.NewClient(db, jobs.Options{InsertOnly: true})
	if n, err := jobs.EnqueueExpired(context.Background(), db, ins); err != nil || n != 0 {
		t.Fatalf("discarded grant re-enqueued: n=%d err=%v", n, err)
	}
}

// T-26: provider Revoke returns nil but readback still shows the edge. The grant
// is never REVOKED; the job retries until discarded and the detector flags it.
func TestReadbackStillPresentNeverRevoked(t *testing.T) {
	db, _ := newDB(t)
	addGrant(t, db, "g-persist", jobs.StateActive, -time.Minute)
	p := &fakeProvider{db: db, persist: map[string]bool{"g-persist": true}}
	c, _ := jobs.NewClient(db, jobs.Options{Guard: newGuard(t, fakeStore{}), Provider: p, Backoff: jobs.ExpBackoff(10*time.Millisecond, 20*time.Millisecond)})
	if _, err := c.Insert(context.Background(), jobs.SpikeRevokeArgs{GrantID: "g-persist", Op: "revoke"}, &river.InsertOpts{MaxAttempts: 3}); err != nil {
		t.Fatal(err)
	}
	start(t, c)
	eventually(t, 30*time.Second, "job discarded", func() bool { return str(t, db, `SELECT state FROM river_job`) == "discarded" })
	if a := str(t, db, `SELECT attempt::text FROM river_job`); a != "3" {
		t.Fatalf("attempt=%s want 3 (still-present must retry)", a)
	}
	if e := str(t, db, `SELECT errors[array_length(errors,1)]->>'error' FROM river_job`); !strings.Contains(e, jobs.ErrStillPresent.Error()) {
		t.Fatalf("last error %q", e)
	}
	if s := str(t, db, `SELECT state FROM spike_grants WHERE id='g-persist'`); s != jobs.StateActive {
		t.Fatalf("grant state %s want ACTIVE (never REVOKED)", s)
	}
	if ids, err := jobs.MarkOverdue(context.Background(), db, time.Second); err != nil || len(ids) != 1 {
		t.Fatalf("detector ids=%v err=%v", ids, err)
	}
}

// T-24/TF-001: the revoke worker goes through guard.AuthorizeOwnedRevocation. A
// deny (Terraform-protected, not broker-owned, no edge keys) never reaches the
// provider; the grant keeps a detector-visible state with a reason code.
func TestGuardDenyNoProviderCall(t *testing.T) {
	db, _ := newDB(t)
	ctx := context.Background()
	addGrant(t, db, "g-tf", jobs.StateActive, -time.Minute)
	addGrant(t, db, "g-observed", jobs.StateOverdue, -time.Minute)
	if _, err := db.Exec(ctx, `INSERT INTO spike_grants(id,state,expires_at) VALUES('g-nokeys','ACTIVE',now()-interval '1 minute')`); err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{db: db}
	g := newGuard(t, fakeStore{protected: map[string]bool{"res:g-tf": true}, notOwned: map[string]bool{"g-observed": true}})
	c, _ := jobs.NewClient(db, jobs.Options{Guard: g, Provider: p})
	ids := []string{"g-tf", "g-observed", "g-nokeys"}
	for _, id := range ids {
		if _, err := c.Insert(ctx, jobs.SpikeRevokeArgs{GrantID: id, Op: "revoke"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	start(t, c)
	eventually(t, 10*time.Second, "all jobs cancelled", func() bool {
		return str(t, db, `SELECT count(*)::text FROM river_job WHERE state='cancelled'`) == "3"
	})
	p.mu.Lock()
	if len(p.order) != 0 {
		t.Fatalf("provider Revoke called for %v", p.order)
	}
	p.mu.Unlock()
	for _, id := range ids {
		if s := str(t, db, `SELECT state FROM spike_grants WHERE id=$1`, id); s == jobs.StateRevoked || s == jobs.StateBlocked {
			t.Fatalf("%s state %s", id, s)
		}
		if r := str(t, db, `SELECT reason FROM spike_grants WHERE id=$1`, id); r != jobs.ReasonRevokeGuardDenied {
			t.Fatalf("%s reason %q", id, r)
		}
	}
	if s := str(t, db, `SELECT state FROM spike_grants WHERE id='g-observed'`); s != jobs.StateOverdue {
		t.Fatalf("g-observed state %s want REVOKE_OVERDUE", s)
	}
	if od, err := jobs.MarkOverdue(ctx, db, time.Second); err != nil || len(od) != 2 {
		t.Fatalf("detector ids=%v err=%v", od, err)
	}
	ins, _ := jobs.NewClient(db, jobs.Options{InsertOnly: true})
	if n, err := jobs.EnqueueExpired(ctx, db, ins); err != nil || n != 0 {
		t.Fatalf("guard-denied grants re-enqueued: n=%d err=%v", n, err)
	}
}

// A worker built without a guard fails closed: no provider call, not REVOKED.
func TestNilGuardFailsClosed(t *testing.T) {
	db, _ := newDB(t)
	addGrant(t, db, "g-noguard", jobs.StateActive, -time.Minute)
	p := &fakeProvider{db: db}
	c, _ := jobs.NewClient(db, jobs.Options{Provider: p})
	c.Insert(context.Background(), jobs.SpikeRevokeArgs{GrantID: "g-noguard", Op: "revoke"}, nil) //nolint:errcheck
	start(t, c)
	eventually(t, 10*time.Second, "job cancelled", func() bool { return str(t, db, `SELECT state FROM river_job`) == "cancelled" })
	if w := p.calls(t, "g-noguard", "write"); w != 0 {
		t.Fatalf("provider writes=%d want 0", w)
	}
	if s := str(t, db, `SELECT state FROM spike_grants WHERE id='g-noguard'`); s == jobs.StateRevoked {
		t.Fatal("revoked without a guard")
	}
}
