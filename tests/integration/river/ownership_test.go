//go:build integration

package riverit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers"
)

// drive runs Provision until it stops snoozing (a River snooze re-runs the
// job; here the test does) and returns the final error.
func drive(t *testing.T, w *jobs.Worker, id uuid.UUID) error {
	t.Helper()
	var snooze *river.JobSnoozeError
	for range 200 {
		err := w.Provision(ctx, id)
		if !errors.As(err, &snooze) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("provision kept snoozing")
	return nil
}

// expectedAttrs is what the mock writes for the default test grant.
func expectedAttrs(e *jobstest.Env) map[string]string {
	return map[string]string{"principal": e.User.String(), "kind": jobstest.Entitlement.Kind, "permission": jobstest.Entitlement.Permission}
}

// SEC-003: an edge that appears out of band after preflight is never adopted
// as broker-owned, even when it is attribute-identical to what we would have
// written. With no write sent (op INTENT) or the provider reporting the edge
// already present, the edge is recorded OBSERVED and the grant is held
// AMBIGUOUS_OWNERSHIP with an alert; it is never ACTIVE.
func TestOutOfBandEdgeNeverAdopted(t *testing.T) {
	for name, c := range map[string]struct {
		race    func(e *jobstest.Env, edge string)
		applies int
		op      string
	}{
		// Appears between preflight and the APPLY step: no write was sent.
		"after preflight": {func(e *jobstest.Env, edge string) {
			e.Mock.AfterPreflight = func() { e.Mock.Seed(edge, expectedAttrs(e)) }
		}, 0, "NOT_APPLIED"},
		// Appears between the APPLY step's readback and the write: the write
		// was sent but the provider reports the edge already there.
		"during apply": {func(e *jobstest.Env, edge string) {
			// Synchronous: BeforeApply runs after the APPLY step's readback
			// saw the edge absent and the write marker is persisted, right
			// before the provider write. No timing involved.
			e.Mock.BeforeApply = func(providers.Operation) {
				e.Mock.BeforeApply = nil
				e.Mock.Seed(edge, expectedAttrs(e))
			}
		}, 1, "AMBIGUOUS"},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			edge := e.ManageableEdge("oob")
			g := e.Grant(edge, time.Hour)
			c.race(e, edge)
			var cancel *river.JobCancelError
			if err := drive(t, w, g.ID); !errors.As(err, &cancel) {
				t.Fatalf("want job cancel (hold), got %v", err)
			}
			if s, r := e.State(g.ID); s != string(domain.GrantProvisioning) || r != string(domain.ReasonAmbiguousOwnership) {
				t.Fatalf("grant %s/%s, want PROVISIONING/AMBIGUOUS_OWNERSHIP", s, r)
			}
			if s := e.Str(`SELECT state||':'||broker_created||':'||removable FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false:false" {
				t.Fatalf("assignment %q, want OBSERVED:false:false", s)
			}
			if s := e.Str(`SELECT state FROM provider_operations WHERE grant_id = $1`, g.ID); s != c.op {
				t.Fatalf("APPLY op %s, want %s", s, c.op)
			}
			if n := e.Mock.Calls("Apply"); n != c.applies {
				t.Fatalf("Apply %d, want %d", n, c.applies)
			}
			if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2 AND payload->>'reason' = $3`,
				audit.TopicGrantAtRisk, g.ID.String(), string(domain.ReasonAmbiguousOwnership)); n != 1 {
				t.Fatalf("%d ambiguous-ownership at-risk alerts, want 1", n)
			}
			if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2`, audit.TopicRevokeOverdue, g.ID.String()); n != 0 {
				t.Fatalf("%d revoke.overdue alerts for a grant that was never active", n)
			}
			if n := e.Count(`SELECT count(*) FROM grants WHERE activated_at IS NOT NULL`); n != 0 {
				t.Fatal("grant on an unowned edge was activated")
			}
			// Reconcile never re-drives the held grant, and the external edge stays.
			o := jobstest.Fast
			o.JobTimeout = time.Millisecond
			time.Sleep(10 * time.Millisecond)
			if res, err := e.Worker(o).Reconcile(ctx, insertClient(t, e)); err != nil || res.Recovered != 0 {
				t.Fatalf("held grant re-driven: %+v %v", res, err)
			}
			if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
				t.Fatal("external edge was touched")
			}
			e.VerifyChain("grant", g.ID)
		})
	}
}

// T-05 with concurrency: two grants for the same absent edge provision at the
// same time. Provisioning is serialized per edge: exactly one Apply, one
// broker-owned assignment, and the second grant shares it through a ref once
// it is verified.
func TestConcurrentGrantsSameEdge(t *testing.T) {
	e := jobstest.New(t, "")
	edge := e.ManageableEdge("race")
	e.Mock.Delay("Inspect", 200*time.Millisecond) // both preflights read "absent"
	e.Mock.Delay("Apply", 300*time.Millisecond)
	a, b := e.Grant(edge, time.Hour), e.Grant(edge, time.Hour)
	o := jobstest.Fast
	o.MaxWorkers = 4
	jobstest.Start(t, e.Worker(o))
	e.Insert(jobs.ProvisionArgs{GrantID: a.ID}, nil)
	e.Insert(jobs.ProvisionArgs{GrantID: b.ID}, nil)
	e.WaitState(a.ID, domain.GrantActive, 30*time.Second)
	e.WaitState(b.ID, domain.GrantActive, 30*time.Second)
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply %d, want 1 (provisioning not serialized per edge)", n)
	}
	if n := e.Count(`SELECT count(*) FROM provider_operations WHERE kind = 'APPLY'`); n != 1 {
		t.Fatalf("%d APPLY operations, want 1", n)
	}
	if s := e.Str(`SELECT string_agg(state||':'||broker_created, ',') FROM provider_assignments`); s != "PRESENT_VERIFIED:true" {
		t.Fatalf("assignments %s", s)
	}
	if n := e.Count(`SELECT count(*) FROM grant_assignment_refs WHERE state = 'ACTIVE'`); n != 2 {
		t.Fatalf("%d active refs, want 2", n)
	}
}

// A second grant that preflights while the first grant's write landed but is
// not yet verified waits for it (snooze) instead of recording the edge as
// preexisting access, then shares it.
func TestSecondGrantWaitsForInflightApply(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	edge := e.ManageableEdge("wait")
	a, b := e.Grant(edge, time.Hour), e.Grant(edge, time.Hour)
	e.Mock.ReadbackLag(1000)
	var snooze *river.JobSnoozeError
	if err := w.Provision(ctx, a.ID); !errors.As(err, &snooze) {
		t.Fatalf("first grant: want snooze in VERIFYING, got %v", err)
	}
	if err := w.Provision(ctx, b.ID); !errors.As(err, &snooze) {
		t.Fatalf("second grant: want snooze while the first APPLY is in flight, got %v", err)
	}
	if s, _ := e.State(b.ID); s != string(domain.GrantPreflight) {
		t.Fatalf("second grant %s, want PREFLIGHT", s)
	}
	if n := e.Count(`SELECT count(*) FROM provider_assignments`); n != 0 {
		t.Fatal("in-flight edge recorded before verification")
	}
	e.Mock.ReadbackLag(0)
	for _, id := range []uuid.UUID{a.ID, b.ID} {
		if err := drive(t, w, id); err != nil {
			t.Fatal(err)
		}
		if s, r := e.State(id); s != string(domain.GrantActive) {
			t.Fatalf("grant %s %s/%s, want ACTIVE", id, s, r)
		}
	}
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply %d, want 1", n)
	}
	if n := e.Count(`SELECT count(*) FROM grant_assignment_refs WHERE state = 'ACTIVE'`); n != 2 {
		t.Fatalf("%d active refs, want 2", n)
	}
}

// Stale-operation recovery and the job's own retry never act on one operation
// at the same time: each claims the op row first, the loser snoozes. Without
// the claim both read "absent" and both write.
func TestRecoveryClaimsOperation(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	g := e.Grant(e.ManageableEdge("claim"), time.Hour)
	e.Mock.FailNext("Apply", errors.New("transient: throttled"))
	if err := w.Provision(ctx, g.ID); err == nil {
		t.Fatal("transient Apply failure not retried")
	}
	if s := e.Str(`SELECT state FROM provider_operations WHERE grant_id = $1`, g.ID); s != "SENT" {
		t.Fatalf("op %s, want SENT (write marker persisted before Apply)", s)
	}
	opID := uuid.MustParse(e.Str(`SELECT id::text FROM provider_operations WHERE grant_id = $1`, g.ID))
	// Hold the job inside its readback (it has claimed the op) until the
	// recovery attempt has returned: explicit sync, no sleeps.
	inRead, release := make(chan struct{}), make(chan struct{})
	e.Mock.AfterInspect = func() {
		e.Mock.AfterInspect = nil
		close(inRead)
		<-release
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Go(func() { errs[0] = w.Provision(ctx, g.ID) })
	<-inRead
	errs[1] = w.Recover(ctx, opID)
	close(release)
	wg.Wait()
	var snooze *river.JobSnoozeError
	if !errors.As(errs[1], &snooze) {
		t.Fatalf("concurrent recovery got %v, want a snooze (op claimed by the running job)", errs[1])
	}
	if err := drive(t, w, g.ID); err != nil {
		t.Fatal(err)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantActive) {
		t.Fatalf("grant %s/%s, want ACTIVE", s, r)
	}
	if n := e.Mock.Calls("Apply"); n != 2 {
		t.Fatalf("Apply %d, want 2 (the failed one plus exactly one retry)", n)
	}
	if s := e.Str(`SELECT state||':'||coalesce(lease_owner, '-') FROM provider_operations WHERE id = $1`, opID); s != "CONFIRMED:-" {
		t.Fatalf("op %s, want CONFIRMED with the lease released", s)
	}
}

// CORE-005: ACTIVE only on a readback that matches the expected edge exactly.
// A present edge with the wrong permission, principal or an extra attribute
// is never ACTIVE and never recorded as owned; it ends VERIFY_TIMEOUT. The
// shared path is held to the same check.
func TestExactEdgeMatchBeforeActive(t *testing.T) {
	wrong := func(k, v string) func(e *jobstest.Env, edge string) {
		return func(e *jobstest.Env, edge string) {
			attrs := expectedAttrs(e)
			attrs[k] = v
			e.Mock.AfterApply = func(providers.Operation) { e.Mock.Seed(edge, attrs) }
		}
	}
	for name, mutate := range map[string]func(e *jobstest.Env, edge string){
		"wrong permission": wrong("permission", "admin"),
		"wrong principal":  wrong("principal", uuid.NewString()),
		"extra attribute": func(e *jobstest.Env, edge string) {
			e.Mock.AfterApply = func(providers.Operation) { e.Mock.AttrDrift(edge) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			o := jobstest.Fast
			o.VerifyTimeout = 300 * time.Millisecond
			w := e.Worker(o)
			edge := e.ManageableEdge("exact")
			g := e.Grant(edge, time.Hour)
			mutate(e, edge)
			var cancel *river.JobCancelError
			if err := drive(t, w, g.ID); !errors.As(err, &cancel) {
				t.Fatalf("want VERIFY_TIMEOUT hold, got %v", err)
			}
			if s, r := e.State(g.ID); s != string(domain.GrantVerifying) || r != string(domain.ReasonVerifyTimeout) {
				t.Fatalf("grant %s/%s, want VERIFYING/VERIFY_TIMEOUT", s, r)
			}
			if n := e.Count(`SELECT count(*) FROM grants WHERE activated_at IS NOT NULL`); n != 0 {
				t.Fatal("mismatched edge was activated")
			}
			if n := e.Count(`SELECT count(*) FROM provider_assignments WHERE broker_created OR state = 'PRESENT_VERIFIED'`); n != 0 {
				t.Fatal("mismatched edge recorded as owned")
			}
		})
	}

	t.Run("shared edge drifts before verification", func(t *testing.T) {
		e := jobstest.New(t, "")
		o := jobstest.Fast
		o.VerifyTimeout = 300 * time.Millisecond
		w := e.Worker(o)
		edge := e.ManageableEdge("exact-shared")
		activate(t, e, w, edge, time.Hour)
		second := e.Grant(edge, time.Hour)
		w.Authorizer = driftOnAuthorize{e: e, edge: edge}
		var cancel *river.JobCancelError
		if err := drive(t, w, second.ID); !errors.As(err, &cancel) {
			t.Fatalf("want VERIFY_TIMEOUT hold, got %v", err)
		}
		if s, r := e.State(second.ID); s != string(domain.GrantVerifying) || r != string(domain.ReasonVerifyTimeout) {
			t.Fatalf("shared grant %s/%s, want VERIFYING/VERIFY_TIMEOUT", s, r)
		}
		if n := e.Count(`SELECT count(*) FROM grants WHERE id = $1 AND activated_at IS NOT NULL`, second.ID); n != 0 {
			t.Fatal("drifted shared edge was activated")
		}
	})
}

// driftOnAuthorize allows, then drifts the edge out of band: after the
// preflight ownership check, before the shared readback.
type driftOnAuthorize struct {
	e    *jobstest.Env
	edge string
}

func (d driftOnAuthorize) AuthorizeProvision(c context.Context, p jobs.Provision) (audit.DecisionRecord, error) {
	d.e.Mock.AttrDrift(d.edge)
	return jobstest.AllowAll{}.AuthorizeProvision(c, p)
}

// A VERIFY_TIMEOUT hold may leave a landed write with no expiry clock: the
// River-independent detector alerts on it once per hold.
func TestVerifyTimeoutAlerted(t *testing.T) {
	e := jobstest.New(t, "")
	o := jobstest.Fast
	o.VerifyTimeout = 300 * time.Millisecond
	w := e.Worker(o)
	g := e.Grant(e.ManageableEdge("vt-alert"), time.Hour)
	e.Mock.ReadbackLag(1000)
	var cancel *river.JobCancelError
	if err := drive(t, w, g.ID); !errors.As(err, &cancel) {
		t.Fatalf("want VERIFY_TIMEOUT hold, got %v", err)
	}
	alerts := func() int {
		return e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2 AND payload->>'reason' = $3`,
			audit.TopicGrantAtRisk, g.ID.String(), string(domain.ReasonVerifyTimeout))
	}
	if n := alerts(); n != 0 {
		t.Fatalf("%d alerts before the detector ran", n)
	}
	var mu sync.Mutex
	var seen []uuid.UUID
	c, stop := context.WithTimeout(ctx, 400*time.Millisecond)
	defer stop()
	if err := w.RunOverdueDetector(c, 50*time.Millisecond, func(ids []uuid.UUID) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, ids...)
	}, func(err error) { t.Error(err) }); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != g.ID {
		t.Fatalf("detector reported %v, want [%s] once", seen, g.ID)
	}
	if n := alerts(); n != 1 {
		t.Fatalf("%d VERIFY_TIMEOUT alerts, want exactly 1", n)
	}
	if res, err := w.Reconcile(ctx, insertClient(t, e)); err != nil || len(res.AtRisk) != 0 {
		t.Fatalf("reconcile re-alerted: %+v %v", res, err)
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2`, audit.TopicRevokeOverdue, g.ID.String()); n != 0 {
		t.Fatalf("%d revoke.overdue alerts for a grant that was never active", n)
	}
}

// beforeInspect runs hook once, right before the first Inspect: another
// grant's whole preflight and write land between a pre-read check and the read.
type beforeInspect struct {
	providers.Provider
	once sync.Once
	hook func()
}

func (b *beforeInspect) Inspect(c context.Context, t providers.Target) (providers.ObservedState, error) {
	b.once.Do(b.hook)
	return b.Provider.Inspect(c, t)
}

// The in-flight check runs after the edge is read: a second grant that reads
// the edge after the first grant's write landed (still unverified) waits and
// shares it. It is never BLOCKED ALREADY_HAS_ACCESS, and the first grant's
// edge is never recorded OBSERVED (which would strand the first grant in
// VERIFYING on the live-edge unique index).
func TestSecondGrantReadsInflightWrite(t *testing.T) {
	e := jobstest.New(t, "")
	wa, wb := e.Worker(jobstest.Fast), e.Worker(jobstest.Fast)
	edge := e.ManageableEdge("read-after")
	a, b := e.Grant(edge, time.Hour), e.Grant(edge, time.Hour)
	e.Mock.ReadbackLag(1000)
	var snooze *river.JobSnoozeError
	wb.Providers = providers.Registry{domain.ProviderMock: &beforeInspect{Provider: e.Mock, hook: func() {
		if err := wa.Provision(ctx, a.ID); !errors.As(err, &snooze) {
			t.Errorf("first grant: want snooze in VERIFYING, got %v", err)
		}
	}}}
	if err := wb.Provision(ctx, b.ID); !errors.As(err, &snooze) {
		s, r := e.State(b.ID)
		t.Fatalf("second grant: want snooze while the first APPLY is in flight, got %v (%s/%s)", err, s, r)
	}
	if n := e.Count(`SELECT count(*) FROM provider_assignments`); n != 0 {
		t.Fatal("in-flight edge recorded before verification")
	}
	e.Mock.ReadbackLag(0)
	for _, id := range []uuid.UUID{a.ID, b.ID} {
		if err := drive(t, wb, id); err != nil {
			t.Fatal(err)
		}
		if s, r := e.State(id); s != string(domain.GrantActive) {
			t.Fatalf("grant %s %s/%s, want ACTIVE", id, s, r)
		}
	}
	if s := e.Str(`SELECT string_agg(state||':'||broker_created, ',') FROM provider_assignments`); s != "PRESENT_VERIFIED:true" {
		t.Fatalf("assignments %s", s)
	}
}

// SEC-003 on rollback: an APPLY op still INTENT never wrote, so a matching
// edge present at rollback is not ours. It is never adopted (recordOwned would
// refuse it and retry forever); the grant goes to the ambiguous hold and the
// edge is left alone.
func TestRollbackIntentApplyNotAdopted(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	edge := e.ManageableEdge("rb-intent")
	g := e.Grant(edge, time.Hour)
	e.Mock.ReadbackLag(1000)
	var snooze *river.JobSnoozeError
	if err := w.Provision(ctx, g.ID); !errors.As(err, &snooze) {
		t.Fatalf("want snooze in VERIFYING, got %v", err)
	}
	e.Mock.ReadbackLag(0)
	// Out of band: the op never sent its write; an identical edge exists.
	if _, err := e.Pool.Exec(ctx, `UPDATE provider_operations SET state = 'INTENT' WHERE grant_id = $1`, g.ID); err != nil {
		t.Fatal(err)
	}
	e.Mock.Seed(edge, expectedAttrs(e))
	var cancel *river.JobCancelError
	if err := w.Revoke(ctx, g.ID, jobs.RevokeRollback); !errors.As(err, &cancel) {
		t.Fatalf("want ambiguous hold (job cancel), got %v", err)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantRevokeOverdue) || r != string(domain.ReasonAmbiguousOwnership) {
		t.Fatalf("grant %s/%s, want REVOKE_OVERDUE/AMBIGUOUS_OWNERSHIP", s, r)
	}
	if n := e.Count(`SELECT count(*) FROM provider_assignments WHERE broker_created OR removable OR state = 'PRESENT_VERIFIED'`); n != 0 {
		t.Fatal("unwritten edge recorded as owned")
	}
	if s := e.Str(`SELECT state||':'||broker_created||':'||removable FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false:false" {
		t.Fatalf("assignment %q, want the unwritten edge recorded OBSERVED:false:false", s)
	}
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
		t.Fatal("external edge was touched")
	}
}
