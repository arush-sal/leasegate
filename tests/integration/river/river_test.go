//go:build integration

// Package riverit proves LeaseGate's durable jobs on River OSS + PostgreSQL
// 18.7 against the real schema (ADR-0004, spec 8.3, CORE-005..007, T-24/25/26).
// Each test gets its own database; the provider is the mock.
package riverit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers"
)

var ctx = context.Background()

// activate provisions a grant to ACTIVE synchronously.
func activate(t *testing.T, e *jobstest.Env, w *jobs.Worker, edge string, dur time.Duration) uuid.UUID {
	t.Helper()
	g := e.Grant(edge, dur)
	if err := w.Provision(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantActive) {
		t.Fatalf("grant %s %s (%s), want ACTIVE", g.ID, s, r)
	}
	return g.ID
}

func insertClient(t *testing.T, e *jobstest.Env) *river.Client[pgx.Tx] {
	t.Helper()
	c, err := jobs.NewInsertClient(e.Pool)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func jobState(e *jobstest.Env, kind string) string {
	return e.Str(`SELECT state::text FROM river_job WHERE kind = $1 ORDER BY id DESC LIMIT 1`, kind)
}

// Transactional enqueue: grant row and job commit or roll back together, and
// the committed job runs to a verified ACTIVE grant.
func TestTransactionalEnqueue(t *testing.T) {
	e := jobstest.New(t, "")
	edge := e.ManageableEdge("tx")
	c := insertClient(t, e)
	for _, commit := range []bool{false, true} {
		tx, err := e.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		g, err := jobstest.InsertApproved(ctx, e.Q.WithTx(tx), e.User, edge, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.InsertTx(ctx, tx, jobs.ProvisionArgs{GrantID: g.ID}, nil); err != nil {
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
	if n := e.Count(`SELECT count(*) FROM grants`); n != 1 {
		t.Fatalf("%d grants, want 1 (rollback left a row)", n)
	}
	if n := e.Count(`SELECT count(*) FROM river_job WHERE kind = 'provision_grant'`); n != 1 {
		t.Fatalf("%d jobs, want 1", n)
	}
	id := uuid.MustParse(e.Str(`SELECT id::text FROM grants`))
	jobstest.Start(t, e.Worker(jobstest.Fast))
	e.WaitState(id, domain.GrantActive, 20*time.Second)
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply calls %d, want 1", n)
	}
}

// Duplicate events dedupe by args; different args do not.
func TestUniqueDedupe(t *testing.T) {
	e := jobstest.New(t, "")
	c := insertClient(t, e)
	a, b := uuid.New(), uuid.New()
	ins := func(args river.JobArgs) bool {
		r, err := c.Insert(ctx, args, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r.UniqueSkippedAsDuplicate
	}
	if ins(jobs.RevokeArgs{GrantID: a, Op: jobs.RevokeExpire}) || !ins(jobs.RevokeArgs{GrantID: a, Op: jobs.RevokeExpire}) {
		t.Fatal("duplicate revoke not skipped")
	}
	if ins(jobs.RevokeArgs{GrantID: a, Op: jobs.RevokeSurrender}) || ins(jobs.RevokeArgs{GrantID: b, Op: jobs.RevokeExpire}) {
		t.Fatal("distinct args wrongly deduped")
	}
	if ins(jobs.ProvisionArgs{GrantID: a}) || !ins(jobs.ProvisionArgs{GrantID: a}) {
		t.Fatal("duplicate provision not skipped")
	}
}

// Happy path through River: provision -> ACTIVE (clock from verification),
// periodic reconciler expires it -> REVOKED with readback proof; one write
// each way; every row and the audit chain are consistent.
func TestProvisionExpireRevoke(t *testing.T) {
	e := jobstest.New(t, "")
	edge := e.ManageableEdge("happy")
	o := jobstest.Fast
	o.ReconcileEvery = 500 * time.Millisecond
	w := e.Worker(o)
	g := e.Grant(edge, 2*time.Second)
	e.Insert(jobs.ProvisionArgs{GrantID: g.ID}, nil)
	jobstest.Start(t, w)
	e.WaitState(g.ID, domain.GrantActive, 20*time.Second)
	e.WaitState(g.ID, domain.GrantRevoked, 30*time.Second)
	if a, r := e.Mock.Calls("Apply"), e.Mock.Calls("Revoke"); a != 1 || r != 1 {
		t.Fatalf("Apply=%d Revoke=%d, want 1/1", a, r)
	}
	if s := e.Str(`SELECT string_agg(kind||':'||state, ',' ORDER BY created_at) FROM provider_operations`); s != "APPLY:CONFIRMED,REVOKE:CONFIRMED" {
		t.Fatalf("operations %s", s)
	}
	if s := e.Str(`SELECT state FROM provider_assignments`); s != "REMOVED_VERIFIED" {
		t.Fatalf("assignment %s", s)
	}
	if n := e.Count(`SELECT count(*) FROM grants WHERE revoke_verified_at IS NOT NULL AND expires_at = activated_at + interval '2 seconds'`); n != 1 {
		t.Fatal("expires_at must be activated_at + approved duration and revoke_verified_at set")
	}
	if n := e.Count(`SELECT count(*) FROM policy_decisions WHERE allow AND guard_result = 'PASS' AND action = $1`, jobs.ActionProvision); n != 1 {
		t.Fatalf("%d allow decisions", n)
	}
	e.VerifyChain("grant", g.ID)
	want := "grant.preflight,grant.pass,grant.applied,grant.verified,grant.expire,grant.revoke,grant.revoke_sent,grant.revoke_verified"
	if s := e.Str(`SELECT string_agg(action, ',' ORDER BY seq) FROM audit_events WHERE entity_id = $1`, g.ID); s != want {
		t.Fatalf("audit %s\nwant  %s", s, want)
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE key = $1`, g.ID.String()); n < 8 {
		t.Fatalf("%d outbox rows, want one per transition", n)
	}
}

// T-01 (worker path): an allow-all policy cannot provision onto a
// tag-protected target; T-02: stale or unselected evidence also blocks. No
// provider write in any case; request mirrors BLOCKED; decision is recorded.
func TestGuardBlocksProvision(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	user := "mock/" + jobstest.Scope + "/user/alice"
	e.Resource(user, false, "MANAGEABLE", time.Now())
	for name, c := range map[string]struct {
		tagged bool
		sel    string
		age    time.Duration
		want   domain.ReasonCode
	}{
		"tagged+MANAGEABLE": {true, "MANAGEABLE", 0, domain.ReasonProtectedTerraform},
		"untagged+stale":    {false, "MANAGEABLE", 25 * time.Hour, domain.ReasonEvidenceStale},
		"untagged+unselect": {false, "", 0, domain.ReasonOwnershipUnknown},
		"untagged+EXCLUDED": {false, "EXCLUDED", 0, domain.ReasonOwnershipUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			repo := "mock/" + jobstest.Scope + "/repo/" + strings.ReplaceAll(name, "+", "-")
			e.Resource(repo, c.tagged, c.sel, time.Now().Add(-c.age))
			edge := repo + "/collaborator/alice"
			e.Edge(edge, repo, user)
			g := e.Grant(edge, time.Hour)
			if err := w.Provision(ctx, g.ID); err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(g.ID); s != string(domain.GrantBlocked) || r != string(c.want) {
				t.Fatalf("grant %s/%s, want BLOCKED/%s", s, r, c.want)
			}
			if s := e.Str(`SELECT status FROM requests WHERE id = $1`, g.RequestID); s != string(domain.RequestBlocked) {
				t.Fatalf("request %s, want BLOCKED", s)
			}
			if n := e.Count(`SELECT count(*) FROM policy_decisions WHERE NOT allow AND guard_result = 'DENY'`); n == 0 {
				t.Fatal("guard deny not recorded")
			}
			e.VerifyChain("grant", g.ID)
			e.VerifyChain("request", g.RequestID)
		})
	}
	if n := e.Mock.Calls("Apply"); n != 0 {
		t.Fatalf("Apply called %d times", n)
	}
}

// T-04: a preexisting edge is recorded OBSERVED (never owned, never
// removable) and the grant is BLOCKED ALREADY_HAS_ACCESS; nothing is written.
func TestPreexistingEdgeNeverOwned(t *testing.T) {
	e := jobstest.New(t, "")
	edge := e.ManageableEdge("pre")
	e.Mock.Seed(edge, map[string]string{"permission": "write"})
	w := e.Worker(jobstest.Fast)
	g := e.Grant(edge, time.Hour)
	if err := w.Provision(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantBlocked) || r != string(domain.ReasonAlreadyHasAccess) {
		t.Fatalf("grant %s/%s", s, r)
	}
	if s := e.Str(`SELECT state||':'||broker_created||':'||removable FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false:false" {
		t.Fatalf("assignment %s", s)
	}
	// Even a direct revoke job on the observed edge removes nothing.
	if err := w.Revoke(ctx, g.ID, jobs.RevokeExpire); err != nil {
		t.Fatal(err)
	}
	if a, r := e.Mock.Calls("Apply"), e.Mock.Calls("Revoke"); a != 0 || r != 0 {
		t.Fatalf("Apply=%d Revoke=%d", a, r)
	}
	if s, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !s.Present {
		t.Fatal("preexisting edge was removed")
	}
}

// T-05: two grants share one broker-owned edge: one Apply; the first expiry
// is RELEASED (edge kept), the last is REVOKED; one Revoke.
func TestSharedEdge(t *testing.T) {
	e := jobstest.New(t, "")
	edge := e.ManageableEdge("shared")
	w := e.Worker(jobstest.Fast)
	first := activate(t, e, w, edge, time.Hour)
	second := activate(t, e, w, edge, time.Hour)
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply %d, want 1", n)
	}
	if n := e.Count(`SELECT count(*) FROM grant_assignment_refs WHERE state = 'ACTIVE'`); n != 2 {
		t.Fatalf("%d active refs", n)
	}
	if err := w.Revoke(ctx, first, jobs.RevokeExpire); err != nil {
		t.Fatal(err)
	}
	if s, r := e.State(first); s != string(domain.GrantReleased) || r != string(domain.ReasonReleasedShared) {
		t.Fatalf("first %s/%s", s, r)
	}
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
		t.Fatal("first expiry removed the shared edge")
	}
	if err := w.Revoke(ctx, second, jobs.RevokeExpire); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.State(second); s != string(domain.GrantRevoked) {
		t.Fatalf("second %s", s)
	}
	if n := e.Mock.Calls("Revoke"); n != 1 {
		t.Fatalf("Revoke %d, want 1", n)
	}
	e.VerifyChain("grant", first)
	e.VerifyChain("grant", second)
}

// T-13: an invitation is never access; the clock starts at verification after
// acceptance. An unaccepted invite past its deadline rolls back, never ACTIVE.
func TestInvitation(t *testing.T) {
	e := jobstest.New(t, "")
	e.Mock.Outcome(providers.OutcomeInvited)
	w := e.Worker(jobstest.Fast)
	edge := e.ManageableEdge("inv")
	g := e.Grant(edge, time.Hour)
	var snooze *river.JobSnoozeError
	if err := w.Provision(ctx, g.ID); !errors.As(err, &snooze) {
		t.Fatalf("want snooze while invited, got %v", err)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantInvited) || r != string(domain.ReasonInvitationPending) {
		t.Fatalf("grant %s/%s", s, r)
	}
	if n := e.Count(`SELECT count(*) FROM grants WHERE activated_at IS NULL AND id = $1`, g.ID); n != 1 {
		t.Fatal("clock started before acceptance")
	}
	accepted := time.Now()
	if err := e.Mock.Accept(edge); err != nil {
		t.Fatal(err)
	}
	if err := w.Provision(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.State(g.ID); s != string(domain.GrantActive) {
		t.Fatalf("grant %s after accept", s)
	}
	if n := e.Count(`SELECT count(*) FROM grants WHERE activated_at >= $2 AND id = $1`, g.ID, accepted); n != 1 {
		t.Fatal("activated_at precedes acceptance")
	}
	if s := e.Str(`SELECT state FROM invites WHERE grant_id = $1`, g.ID); s != "ACCEPTED" {
		t.Fatalf("invite %s", s)
	}

	// Deadline passes unaccepted: rollback, proven absent, never ACTIVE.
	o := jobstest.Fast
	o.InviteTTL = time.Millisecond
	w2 := e.Worker(o)
	edge2 := e.ManageableEdge("inv2")
	g2 := e.Grant(edge2, time.Hour)
	if err := w2.Provision(ctx, g2.ID); !errors.As(err, &snooze) {
		t.Fatalf("want snooze, got %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	res, err := w2.Reconcile(ctx, insertClient(t, e))
	if err != nil || res.InvitesExpired != 1 {
		t.Fatalf("reconcile %+v %v", res, err)
	}
	if err := w2.Revoke(ctx, g2.ID, jobs.RevokeRollback); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.State(g2.ID); s != string(domain.GrantRevoked) {
		t.Fatalf("rolled back invite %s", s)
	}
	if n := e.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.verified'`, g2.ID); n != 0 {
		t.Fatal("unaccepted invite was activated")
	}
}

// T-24: with OPA unavailable (nil authorizer, or a corrupt bundle) new grants
// are BLOCKED POLICY_EVALUATION_ERROR with no write, while the owned expiry
// revoke still runs through the Go guard alone.
func TestPolicyUnavailable(t *testing.T) {
	e := jobstest.New(t, "")
	ok := e.Worker(jobstest.Fast)
	owned := activate(t, e, ok, e.ManageableEdge("owned"), time.Hour)

	for name, a := range map[string]jobs.Authorizer{"nil": nil, "corrupt": jobstest.Broken{}} {
		w := e.Worker(jobstest.Fast)
		w.Authorizer = a
		g := e.Grant(e.ManageableEdge("new-"+name), time.Hour)
		if err := w.Provision(ctx, g.ID); err != nil {
			t.Fatal(err)
		}
		if s, r := e.State(g.ID); s != string(domain.GrantBlocked) || r != string(domain.ReasonPolicyEvaluationError) {
			t.Fatalf("%s: grant %s/%s", name, s, r)
		}
	}
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply %d, want only the pre-outage one", n)
	}
	if n := e.Count(`SELECT count(*) FROM policy_decisions WHERE code = 'DENY_POLICY_ERROR'`); n != 2 {
		t.Fatalf("%d policy-error decisions", n)
	}
	w := e.Worker(jobstest.Fast)
	w.Authorizer = nil
	if err := w.Revoke(ctx, owned, jobs.RevokeExpire); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.State(owned); s != string(domain.GrantRevoked) {
		t.Fatalf("owned revoke under OPA outage: %s", s)
	}
}

// T-25: the worker process dies right after the provider write (os.Exit in
// AfterApply). A new worker reads back first, confirms, and never re-applies.
func TestCrashAfterApply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mock.json")
	e := jobstest.New(t, path)
	g := e.Grant(e.ManageableEdge("crash"), time.Hour)
	e.Insert(jobs.ProvisionArgs{GrantID: g.ID}, nil)

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperCrashApply$", "-test.v") //nolint:gosec // G204: re-runs this test binary
	cmd.Env = append(os.Environ(), "LG_HELPER=1", "LG_DSN="+e.DSN, "LG_MOCK="+path)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 3 {
			t.Fatalf("helper exit %v, want 3 (died in AfterApply)", err)
		}
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("helper never applied")
	}
	if s, _ := e.State(g.ID); s != string(domain.GrantProvisioning) {
		t.Fatalf("after crash %s, want PROVISIONING", s)
	}
	// The write marker was persisted before Apply; the post-write DB update was lost.
	if s := e.Str(`SELECT state FROM provider_operations`); s != "SENT" {
		t.Fatalf("op %s, want SENT (marker before the write)", s)
	}
	o := jobstest.Fast
	o.ReconcileEvery, o.JobTimeout, o.RescueAfter = 500*time.Millisecond, 2*time.Second, 3*time.Second
	jobstest.Start(t, e.Worker(o))
	e.WaitState(g.ID, domain.GrantActive, 60*time.Second)
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply %d, want 1 (no duplicate mutation)", n)
	}
	// Adopted on the mock's operation-bound creation evidence, not the SENT marker.
	if s := e.Str(`SELECT o.state||':'||coalesce(o.outcome, '-')||':'||a.broker_created FROM provider_operations o
		JOIN provider_assignments a ON a.created_by_operation_id = o.id`); s != "CONFIRMED:APPLIED:true" {
		t.Fatalf("op/assignment %s", s)
	}
}

// TestHelperCrashApply is the worker process TestCrashAfterApply kills.
func TestHelperCrashApply(t *testing.T) {
	if os.Getenv("LG_HELPER") != "1" {
		t.Skip("helper process")
	}
	e := jobstest.Attach(t, os.Getenv("LG_DSN"), os.Getenv("LG_MOCK"))
	e.Mock.AfterApply = func(providers.Operation) { os.Exit(3) }
	jobstest.Start(t, e.Worker(jobstest.Fast))
	select {}
}

// T-26: Revoke reports success but readback still shows the edge: never
// REVOKED until readback proves it gone; retries go back through REVOKING.
func TestReadbackStillPresent(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	id := activate(t, e, w, e.ManageableEdge("lag"), time.Hour)
	e.Mock.ReadbackLag(2)
	jobstest.Start(t, w)
	e.Insert(jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeExpire}, &river.InsertOpts{MaxAttempts: 5})
	e.WaitState(id, domain.GrantRevoked, 30*time.Second)
	if n := e.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.retry'`, id); n != 2 {
		t.Fatalf("%d retries, want 2", n)
	}
	if n := e.Mock.Calls("Revoke"); n != 1 {
		t.Fatalf("Revoke %d, want 1 (retry reads back first)", n)
	}
	if !strings.Contains(e.Str(`SELECT errors[1]->>'error' FROM river_job WHERE kind = 'revoke_grant'`), jobs.ErrStillPresent.Error()) {
		t.Fatal("still-present attempt not recorded as a retryable error")
	}
}

// T-26 exhausted + dead letter: the readback never clears; the job is
// discarded and archived, the grant is never REVOKED and the detector flags it.
func TestReadbackNeverClearsDeadLetter(t *testing.T) {
	e := jobstest.New(t, "")
	o := jobstest.Fast
	var hooked atomic.Int32
	o.OnDeadLetter = func(*rivertype.JobRow, error) { hooked.Add(1) }
	w := e.Worker(o)
	id := activate(t, e, w, e.ManageableEdge("stuck"), time.Second)
	e.Mock.ReadbackLag(1000)
	jobstest.Start(t, w)
	e.Insert(jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeExpire}, &river.InsertOpts{MaxAttempts: 3})
	jobstest.Eventually(t, 30*time.Second, "job discarded", func() bool { return jobState(e, "revoke_grant") == "discarded" })
	if s, _ := e.State(id); s == string(domain.GrantRevoked) {
		t.Fatal("grant REVOKED while readback shows the edge")
	}
	if n := e.Count(`SELECT count(*) FROM job_dead_letters WHERE kind = 'revoke_grant'`); n != 1 || hooked.Load() != 1 {
		t.Fatalf("dead letters %d, hook %d, want 1/1", n, hooked.Load())
	}
	if n, err := w.ArchiveDiscarded(ctx); err != nil || n != 0 {
		t.Fatalf("sweep re-archived %d (%v)", n, err)
	}
	time.Sleep(1100 * time.Millisecond) // past expires_at
	w.Grace = 0
	if ids, err := w.MarkOverdue(ctx); err != nil || len(ids) != 1 {
		t.Fatalf("detector %v %v", ids, err)
	}
	if res, err := w.Reconcile(ctx, insertClient(t, e)); err != nil || res.Revokes != 0 {
		t.Fatalf("discarded grant re-enqueued: %+v %v", res, err)
	}
}

// T-32: readback attributes differ from the recorded post-state: hold
// REVOKE_OVERDUE AMBIGUOUS_OWNERSHIP, open drift, assignment AMBIGUOUS, no
// delete (Round 38, owner-confirmed 2026-11-29).
func TestAmbiguousOwnership(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	edge := e.ManageableEdge("amb")
	id := activate(t, e, w, edge, time.Hour)
	e.Mock.AttrDrift(edge)
	err := w.Revoke(ctx, id, jobs.RevokeExpire)
	var cancel *river.JobCancelError
	if !errors.As(err, &cancel) {
		t.Fatalf("want job cancel, got %v", err)
	}
	if s, r := e.State(id); s != string(domain.GrantRevokeOverdue) || r != string(domain.ReasonAmbiguousOwnership) {
		t.Fatalf("grant %s/%s", s, r)
	}
	if n := e.Mock.Calls("Revoke"); n != 0 {
		t.Fatalf("Revoke %d on ambiguous edge", n)
	}
	if s := e.Str(`SELECT state||':'||removable FROM provider_assignments`); s != "AMBIGUOUS:false" {
		t.Fatalf("assignment %s", s)
	}
	if n := e.Count(`SELECT count(*) FROM drift_events WHERE review_status = 'OPEN' AND edge_key = $1`, edge); n != 1 {
		t.Fatal("no open drift event")
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = 'revoke.overdue' AND key = $1`, id.String()); n == 0 {
		t.Fatal("no overdue alert")
	}
	if res, err := w.Reconcile(ctx, insertClient(t, e)); err != nil || res.Revokes != 0 {
		t.Fatalf("ambiguous grant re-enqueued: %+v %v", res, err)
	}
}

// Revoke guard denials never reach the provider: tag-protected after
// activation, stale evidence, and no guard at all. The grant keeps a
// detector-visible state with a reason and alert; reconcile leaves it alone.
func TestRevokeGuardDeny(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	cases := []struct {
		name  string
		setup func(edge string, w *jobs.Worker)
		want  domain.ReasonCode
	}{
		{"tagged", func(edge string, _ *jobs.Worker) {
			e.Resource(strings.TrimSuffix(edge, "/collaborator/alice"), true, "MANAGEABLE", time.Now())
		}, domain.ReasonRevokeGuardDenied},
		{"stale", func(edge string, _ *jobs.Worker) {
			e.Resource(strings.TrimSuffix(edge, "/collaborator/alice"), false, "MANAGEABLE", time.Now().Add(-25*time.Hour))
		}, domain.ReasonEvidenceStale},
		{"noguard", func(_ string, w *jobs.Worker) { w.Guard = nil }, domain.ReasonRevokeGuardDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			edge := e.ManageableEdge("deny-" + c.name)
			id := activate(t, e, w, edge, time.Hour)
			rw := e.Worker(jobstest.Fast)
			c.setup(edge, rw)
			var cancel *river.JobCancelError
			if err := rw.Revoke(ctx, id, jobs.RevokeExpire); !errors.As(err, &cancel) {
				t.Fatalf("want job cancel, got %v", err)
			}
			if s, r := e.State(id); s != string(domain.GrantRevoking) || r != string(c.want) {
				t.Fatalf("grant %s/%s, want REVOKING/%s", s, r, c.want)
			}
			if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = 'revoke.overdue' AND key = $1`, id.String()); n != 1 {
				t.Fatal("no alert")
			}
		})
	}
	// Their in-flight REVOKE operations are not re-driven by stale-op recovery either.
	o := jobstest.Fast
	o.JobTimeout = time.Millisecond
	time.Sleep(10 * time.Millisecond)
	if res, err := e.Worker(o).Reconcile(ctx, insertClient(t, e)); err != nil || res.Recovered != 0 || res.Revokes != 0 {
		t.Fatalf("held grants re-driven: %+v %v", res, err)
	}
	if n := e.Mock.Calls("Revoke"); n != 0 {
		t.Fatalf("Revoke called %d times", n)
	}
}

// A permanent provider error cancels after one attempt with a reason; the
// grant stays detector-visible and is not re-enqueued.
func TestPermanentRevokeError(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	id := activate(t, e, w, e.ManageableEdge("perm"), time.Second)
	e.Mock.FailNext("Revoke", fmt.Errorf("AccessDenied: %w", jobs.ErrPermanent))
	jobstest.Start(t, w)
	e.Insert(jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeExpire}, nil)
	jobstest.Eventually(t, 20*time.Second, "job cancelled", func() bool { return jobState(e, "revoke_grant") == "cancelled" })
	if a := e.Str(`SELECT attempt::text FROM river_job WHERE kind = 'revoke_grant'`); a != "1" {
		t.Fatalf("attempt %s, want 1", a)
	}
	if s, r := e.State(id); s != string(domain.GrantRevoking) || r != string(domain.ReasonRevokePermanentFailure) {
		t.Fatalf("grant %s/%s", s, r)
	}
	time.Sleep(1100 * time.Millisecond)
	w.Grace = 0
	if ids, err := w.MarkOverdue(ctx); err != nil || len(ids) != 1 {
		t.Fatalf("detector %v %v", ids, err)
	}
	if res, err := w.Reconcile(ctx, insertClient(t, e)); err != nil || res.Revokes != 0 {
		t.Fatalf("held grant re-enqueued: %+v %v", res, err)
	}
}

// The overdue detector is pure SQL + audit: no River client, every watched
// state (ACTIVE, EXPIRED, REVOKING, VERIFY_REVOKE), grace respected.
func TestOverdueDetector(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	future := activate(t, e, w, e.ManageableEdge("future"), time.Hour)
	ids := map[domain.GrantState]uuid.UUID{}
	for _, s := range []domain.GrantState{domain.GrantActive, domain.GrantExpired, domain.GrantRevoking, domain.GrantVerifyRevoke} {
		ids[s] = activate(t, e, w, e.ManageableEdge("od-"+string(s)), time.Second)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, err := e.Pool.Exec(ctx, `UPDATE grants SET state = 'EXPIRED' WHERE id = $1`, ids[domain.GrantExpired]); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pool.Exec(ctx, `UPDATE grants SET state = 'REVOKING' WHERE id = $1`, ids[domain.GrantRevoking]); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pool.Exec(ctx, `UPDATE grants SET state = 'VERIFY_REVOKE' WHERE id = $1`, ids[domain.GrantVerifyRevoke]); err != nil {
		t.Fatal(err)
	}
	w.Grace = time.Hour
	if got, err := w.MarkOverdue(ctx); err != nil || len(got) != 0 {
		t.Fatalf("within grace flagged %v %v", got, err)
	}
	w.Grace = 0
	got, err := w.MarkOverdue(ctx)
	if err != nil || len(got) != 4 {
		t.Fatalf("flagged %v %v, want 4", got, err)
	}
	for s, id := range ids {
		if st, _ := e.State(id); st != string(domain.GrantRevokeOverdue) {
			t.Errorf("%s grant now %s", s, st)
		}
	}
	if st, _ := e.State(future); st != string(domain.GrantActive) {
		t.Fatalf("future grant %s", st)
	}
	if n := e.Count(`SELECT count(*) FROM river_job`); n != 0 {
		t.Fatal("detector used the queue")
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = 'revoke.overdue'`); n != 4 {
		t.Fatalf("%d overdue alerts", n)
	}
}

// Detector errors are surfaced, not swallowed.
func TestDetectorReportsErrors(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	e.Pool.Close()
	c, cancel := context.WithCancel(ctx)
	errs := make(chan error, 16)
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	_ = w.RunOverdueDetector(c, 50*time.Millisecond, nil, func(err error) { errs <- err })
	if len(errs) == 0 {
		t.Fatal("detector swallowed errors")
	}
}

// Full restart: with no worker alive the deadline passes; on startup the
// priority-1 revoke runs before an older priority-2 provision job.
func TestRestartPrioritizesExpired(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	expiring := activate(t, e, w, e.ManageableEdge("prio-due"), time.Second)
	later := e.Grant(e.ManageableEdge("prio-new"), time.Hour)
	e.Insert(jobs.ProvisionArgs{GrantID: later.ID}, nil) // older job
	time.Sleep(1100 * time.Millisecond)
	if res, err := w.Reconcile(ctx, insertClient(t, e)); err != nil || res.Expired != 1 || res.Revokes != 1 {
		t.Fatalf("reconcile %+v %v", res, err)
	}
	if p := e.Str(`SELECT priority::text FROM river_job WHERE kind = 'revoke_grant'`); p != "1" {
		t.Fatalf("revoke priority %s", p)
	}
	o := jobstest.Fast
	o.MaxWorkers = 1
	jobstest.Start(t, e.Worker(o))
	e.WaitState(expiring, domain.GrantRevoked, 20*time.Second)
	e.WaitState(later.ID, domain.GrantActive, 20*time.Second)
	revoked := e.Str(`SELECT min(occurred_at)::text FROM audit_events WHERE entity_id = $1 AND action = 'grant.revoke'`, expiring)
	started := e.Str(`SELECT min(occurred_at)::text FROM audit_events WHERE entity_id = $1 AND action = 'grant.preflight'`, later.ID)
	if revoked >= started {
		t.Fatalf("revoke at %s did not run before provision at %s", revoked, started)
	}
}

// Discovery upserts resources, edges and tag observations; it never writes
// admin_selection, and the tag decides protection.
func TestDiscovery(t *testing.T) {
	e := jobstest.New(t, "")
	repo, user := "mock/"+jobstest.Scope+"/repo/d", "mock/"+jobstest.Scope+"/user/alice"
	e.Mock.AddResource(jobstest.Scope, providers.Resource{Key: repo, Kind: "resource", Tags: map[string]string{jobstest.ProtectKey: jobstest.ProtectValue}})
	e.Mock.AddResource(jobstest.Scope, providers.Resource{Key: user, Kind: "resource", Tags: map[string]string{jobstest.ProtectKey: "manual"}})
	e.Mock.AddResource(jobstest.Scope, providers.Resource{Key: repo + "/collaborator/alice", Kind: "edge", ParentKeys: []string{repo, user}})
	w := e.Worker(jobstest.Fast)
	if err := w.Discover(ctx); err != nil {
		t.Fatal(err)
	}
	e.Select(user, "MANAGEABLE")
	if err := w.Discover(ctx); err != nil { // second pass must keep the selection
		t.Fatal(err)
	}
	if s := e.Str(`SELECT string_agg(key||':'||tag_protected||':'||coalesce(admin_selection,'-'), ',' ORDER BY key) FROM protected_resources`); s != repo+":true:-,"+user+":false:MANAGEABLE" {
		t.Fatalf("observations %s", s)
	}
	if n := e.Count(`SELECT count(*) FROM resources WHERE kind = 'edge' AND parent_keys = $1`, []string{repo, user}); n != 1 {
		t.Fatal("edge not recorded with parents")
	}
	g := e.Grant(repo+"/collaborator/alice", time.Hour)
	if err := w.Provision(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, r := e.State(g.ID); r != string(domain.ReasonProtectedTerraform) {
		t.Fatalf("tag-protected parent gave %s", r)
	}
}

// A write whose readback never verifies is held VERIFY_TIMEOUT with an alert
// and is never ACTIVE (CORE-005: no claim without verified access).
func TestVerifyTimeoutNeverActive(t *testing.T) {
	e := jobstest.New(t, "")
	o := jobstest.Fast
	o.VerifyTimeout = 300 * time.Millisecond
	w := e.Worker(o)
	g := e.Grant(e.ManageableEdge("vt"), time.Hour)
	e.Mock.ReadbackLag(1000)
	jobstest.Start(t, w)
	e.Insert(jobs.ProvisionArgs{GrantID: g.ID}, nil)
	jobstest.Eventually(t, 20*time.Second, "provision cancelled", func() bool { return jobState(e, "provision_grant") == "cancelled" })
	if s, r := e.State(g.ID); s != string(domain.GrantVerifying) || r != string(domain.ReasonVerifyTimeout) {
		t.Fatalf("grant %s/%s, want VERIFYING/VERIFY_TIMEOUT", s, r)
	}
	if n := e.Count(`SELECT count(*) FROM grants WHERE activated_at IS NOT NULL`); n != 0 {
		t.Fatal("unverified grant has an activation time")
	}
}
