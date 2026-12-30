//go:build integration

package riverit

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers"
)

// rc.6 admin force revoke through the worker (mock provider): the overrides
// an operator may apply, and the refusals that keep anything not proven
// LeaseGate's untouched.

func forceArgs(e *jobstest.Env, id uuid.UUID) jobs.RevokeArgs {
	return jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeForce, Force: true, Operator: &e.Admin, Reason: "incident INC-1"}
}

// force runs the force job until it stops returning ErrStillPresent (River
// would retry it) and returns the final error.
func force(t *testing.T, w *jobs.Worker, a jobs.RevokeArgs) error {
	t.Helper()
	for range 20 {
		err := w.RevokeJob(ctx, a)
		if !errors.Is(err, jobs.ErrStillPresent) {
			return err
		}
	}
	t.Fatal("force revoke never settled")
	return nil
}

func wantCancel(t *testing.T, err error) {
	t.Helper()
	var cancel *river.JobCancelError
	if !errors.As(err, &cancel) {
		t.Fatalf("want job cancel (hold), got %v", err)
	}
}

// forceAudit returns the worker's force audit event payload fields for id.
func forceAudit(e *jobstest.Env, id uuid.UUID, action string) (overrides, operator, prior string) {
	return e.Str(`SELECT coalesce(string_agg(o, ',' ORDER BY o), '') FROM audit_events a, jsonb_array_elements_text(a.payload->'overrides') o
		WHERE a.entity_id = $1 AND a.action = $2`, id, action),
		e.Str(`SELECT actor_id::text FROM audit_events WHERE entity_id = $1 AND action = $2 AND actor_kind = 'admin' AND reason = 'incident INC-1'`, id, action),
		e.Str(`SELECT payload->>'prior_state' || '/' || coalesce(payload->>'prior_reason', '') FROM audit_events WHERE entity_id = $1 AND action = $2`, id, action)
}

func repoOf(edge string) string { return strings.TrimSuffix(edge, "/collaborator/alice") }

// A grant held EVIDENCE_STALE, or REVOKE_GUARD_DENIED by a protect tag added
// after it was applied, is removed by force with both recorded as overrides;
// the normal path held it with no provider call.
func TestForceRevokeOverridesHeldEvidence(t *testing.T) {
	for name, c := range map[string]struct {
		setup    func(e *jobstest.Env, edge string)
		held     domain.ReasonCode
		override string
	}{
		"evidence stale": {func(e *jobstest.Env, edge string) {
			e.Resource(repoOf(edge), false, "MANAGEABLE", time.Now().Add(-25*time.Hour))
		}, domain.ReasonEvidenceStale, guard.OverrideEvidence},
		"protect tag after apply": {func(e *jobstest.Env, edge string) {
			e.Resource(repoOf(edge), true, "MANAGEABLE", time.Now())
		}, domain.ReasonRevokeGuardDenied, guard.OverrideProtectTag},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			edge := e.ManageableEdge("held")
			id := activate(t, e, w, edge, time.Hour)
			c.setup(e, edge)
			wantCancel(t, w.Revoke(ctx, id, jobs.RevokeExpire))
			if s, r := e.State(id); s != string(domain.GrantRevoking) || r != string(c.held) {
				t.Fatalf("held %s/%s, want REVOKING/%s", s, r, c.held)
			}
			if err := force(t, w, forceArgs(e, id)); err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(id); s != string(domain.GrantRevoked) || r != string(domain.ReasonAdminRevoked) {
				t.Fatalf("grant %s/%s, want REVOKED/ADMIN_REVOKED", s, r)
			}
			if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); v.Present || e.Mock.Calls("Revoke") != 1 {
				t.Fatalf("edge present %v, Revoke %d, want removed once", v.Present, e.Mock.Calls("Revoke"))
			}
			ov, op, prior := forceAudit(e, id, "grant.force_revoke")
			if ov != c.override || op != e.Admin.String() || prior != "REVOKING/"+string(c.held) {
				t.Fatalf("force audit overrides=%q operator=%q prior=%q", ov, op, prior)
			}
			e.VerifyChain("grant", id)
		})
	}
}

// AMBIGUOUS_OWNERSHIP: while the readback still differs from the verified
// post-state, force refuses and leaves the edge alone; once it matches again
// (the out-of-band change reverted) force removes our edge, overriding the
// AMBIGUOUS assignment and the open drift event.
func TestForceRevokeAmbiguous(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	edge := e.ManageableEdge("amb")
	id := activate(t, e, w, edge, time.Hour)
	e.Mock.AttrDrift(edge)
	wantCancel(t, w.Revoke(ctx, id, jobs.RevokeExpire))
	if s, r := e.State(id); s != string(domain.GrantRevokeOverdue) || r != string(domain.ReasonAmbiguousOwnership) {
		t.Fatalf("held %s/%s", s, r)
	}

	wantCancel(t, force(t, w, forceArgs(e, id)))
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
		t.Fatal("force removed an edge whose readback differs from what LeaseGate verified")
	}
	if s, r := e.State(id); s != string(domain.GrantRevokeOverdue) || r != string(domain.ReasonAmbiguousOwnership) {
		t.Fatalf("after refusal %s/%s, want still held", s, r)
	}
	if code := e.Str(`SELECT payload->>'code' FROM audit_events WHERE entity_id = $1 AND action = 'grant.force_revoke.refused'`, id); code != jobs.RefusedReadbackMismatch {
		t.Fatalf("refusal code %q", code)
	}

	e.Mock.DirectAdd(edge, expectedAttrs(e)) // the out-of-band change is reverted
	if err := force(t, w, forceArgs(e, id)); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.State(id); s != string(domain.GrantRevoked) {
		t.Fatalf("grant %s, want REVOKED", s)
	}
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); v.Present || e.Mock.Calls("Revoke") != 1 {
		t.Fatal("our edge was not removed exactly once")
	}
	if ov, _, _ := forceAudit(e, id, "grant.force_revoke"); ov != guard.OverrideNotRemovable {
		t.Fatalf("overrides %q", ov)
	}
	if s := e.Str(`SELECT state FROM provider_assignments WHERE edge_key = $1`, edge); s != "REMOVED_VERIFIED" {
		t.Fatalf("assignment %s", s)
	}
	e.VerifyChain("grant", id)
}

// An edge LeaseGate never owned (it appeared out of band while the grant was
// in flight) is refused by force: recorded OBSERVED, never touched.
func TestForceRevokeRefusesEdgeNotOurs(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	id, edge := invite(t, e, w, "notours")
	g := struct{ ID uuid.UUID }{id}
	// Someone grants the same access directly (IaC, a team): not our edge.
	e.Mock.DirectAdd(edge, map[string]string{"permission": "admin", "managed-by": "terraform"})
	wantCancel(t, force(t, w, forceArgs(e, g.ID)))
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
		t.Fatal("force touched an edge that is not LeaseGate's")
	}
	if s, r := e.State(g.ID); s != string(domain.GrantRevokeOverdue) || r != string(domain.ReasonAmbiguousOwnership) {
		t.Fatalf("grant %s/%s, want REVOKE_OVERDUE/AMBIGUOUS_OWNERSHIP", s, r)
	}
	if s := e.Str(`SELECT state||':'||broker_created FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false" {
		t.Fatalf("assignment %q", s)
	}
	if code := e.Str(`SELECT payload->>'code' FROM audit_events WHERE entity_id = $1 AND action = 'grant.force_revoke.refused'`, g.ID); code != jobs.RefusedNotOwned {
		t.Fatalf("refusal code %q", code)
	}
	// A second force is refused again; the edge still stands.
	wantCancel(t, force(t, w, forceArgs(e, g.ID)))
	if e.Mock.Calls("Revoke") != 0 {
		t.Fatal("second force touched the edge")
	}
	e.VerifyChain("grant", g.ID)
}

// A shared edge (T-05): force on one grant releases only that grant's
// reference; the edge other grants hold stays.
func TestForceRevokeSharedEdgeOnlyOurReference(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	edge := e.ManageableEdge("shared")
	first := activate(t, e, w, edge, time.Hour)
	second := activate(t, e, w, edge, time.Hour)
	if err := force(t, w, forceArgs(e, first)); err != nil {
		t.Fatal(err)
	}
	if s, r := e.State(first); s != string(domain.GrantReleased) || r != string(domain.ReasonReleasedShared) {
		t.Fatalf("first %s/%s", s, r)
	}
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
		t.Fatal("force removed the edge another grant holds")
	}
	if s, _ := e.State(second); s != string(domain.GrantActive) {
		t.Fatalf("second %s", s)
	}
	if n := e.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.force_revoke' AND payload->>'outcome' = 'released_shared'`, first); n != 1 {
		t.Fatalf("%d force audits for the released reference", n)
	}
	e.VerifyChain("grant", first)
}

// ACTIVE: force moves it to REVOKING as an early admin revoke and removes it.
// VERIFYING (in flight): force rolls it back, adopting only our proven write.
// PROVISIONING: force waits for the in-flight write (snooze), never racing it.
func TestForceRevokeActiveAndInFlight(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	active := activate(t, e, w, e.ManageableEdge("active"), time.Hour)
	if err := force(t, w, forceArgs(e, active)); err != nil {
		t.Fatal(err)
	}
	if n := e.Count(`SELECT count(*) FROM grants WHERE id = $1 AND state = 'REVOKED' AND reason_code = 'ADMIN_REVOKED'
		AND early_revoked_by = $2 AND early_revoke_reason = 'incident INC-1'`, active, e.Admin); n != 1 {
		t.Fatal("active grant not force revoked as an early admin revoke")
	}

	edge := e.ManageableEdge("verifying")
	g := e.Grant(edge, time.Hour)
	e.Mock.ReadbackLag(1)
	var snooze *river.JobSnoozeError
	if err := w.Provision(ctx, g.ID); !errors.As(err, &snooze) {
		t.Fatalf("provision %v, want a verify snooze", err)
	}
	if s, _ := e.State(g.ID); s != string(domain.GrantVerifying) {
		t.Fatalf("grant %s, want VERIFYING", s)
	}
	if err := force(t, w, forceArgs(e, g.ID)); err != nil {
		t.Fatal(err)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantRevoked) || r != string(domain.ReasonAdminRevoked) {
		t.Fatalf("verifying grant %s/%s", s, r)
	}
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); v.Present {
		t.Fatal("our in-flight write was not rolled back")
	}

	prov := e.Grant(e.ManageableEdge("prov"), time.Hour)
	if _, err := e.Pool.Exec(ctx, `UPDATE grants SET state = 'PROVISIONING' WHERE id = $1`, prov.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.RevokeJob(ctx, forceArgs(e, prov.ID)); !errors.As(err, &snooze) {
		t.Fatalf("force on PROVISIONING = %v, want a snooze", err)
	}
	if s, _ := e.State(prov.ID); s != string(domain.GrantProvisioning) {
		t.Fatalf("PROVISIONING grant moved to %s", s)
	}
}

// A malformed force job (missing operator or reason, or force without the
// force op) is cancelled and never runs, with or without overrides.
func TestForceRevokeMalformedJobCancelled(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	id := activate(t, e, w, e.ManageableEdge("bad"), time.Hour)
	for _, a := range []jobs.RevokeArgs{
		{GrantID: id, Op: jobs.RevokeForce, Force: true, Operator: &e.Admin},
		{GrantID: id, Op: jobs.RevokeForce, Force: true, Reason: "x"},
		{GrantID: id, Op: jobs.RevokeForce, Operator: &e.Admin, Reason: "x"},
		{GrantID: id, Op: jobs.RevokeExpire, Force: true, Operator: &e.Admin, Reason: "x"},
	} {
		wantCancel(t, w.RevokeJob(ctx, a))
	}
	if s, _ := e.State(id); s != string(domain.GrantActive) || e.Mock.Calls("Revoke") != 0 {
		t.Fatalf("malformed job acted: %s", s)
	}
}

// RevokeHeld: on the revoke side with a hold reason, or with a discarded
// revoke job and none live; live reports a queued or running revoke job.
func TestRevokeHeld(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	held := func(id uuid.UUID) (bool, bool) {
		t.Helper()
		g, err := e.Q.GetGrant(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		h, l, err := jobs.RevokeHeld(ctx, e.Pool, g)
		if err != nil {
			t.Fatal(err)
		}
		return h, l
	}
	active := activate(t, e, w, e.ManageableEdge("h-active"), time.Hour)
	if h, l := held(active); h || l {
		t.Fatalf("active grant held=%v live=%v", h, l)
	}
	stale := e.ManageableEdge("h-stale")
	id := activate(t, e, w, stale, time.Hour)
	e.Resource(repoOf(stale), false, "MANAGEABLE", time.Now().Add(-25*time.Hour))
	wantCancel(t, w.Revoke(ctx, id, jobs.RevokeExpire))
	if h, l := held(id); !h || l {
		t.Fatalf("EVIDENCE_STALE grant held=%v live=%v", h, l)
	}
	e.Insert(jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeRetry}, nil)
	if h, l := held(id); !h || !l {
		t.Fatalf("queued retry held=%v live=%v, want both", h, l)
	}

	disc := activate(t, e, w, e.ManageableEdge("h-disc"), time.Hour)
	if _, err := e.Pool.Exec(ctx, `UPDATE grants SET state = 'REVOKING' WHERE id = $1`, disc); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pool.Exec(ctx, `INSERT INTO river_job (kind, args, state, max_attempts, finalized_at, queue, priority)
		VALUES ('revoke_grant', jsonb_build_object('grant_id', $1::text, 'op', 'expire'), 'discarded', 1, now(), 'default', 1)`, disc); err != nil {
		t.Fatal(err)
	}
	if h, l := held(disc); !h || l {
		t.Fatalf("discarded revoke job held=%v live=%v", h, l)
	}
}

// rc.6 end-all defense in depth: a grant whose beneficiary is disabled is
// never provisioned (BLOCKED POLICY_DENIED before any provider write).
func TestDisabledBeneficiaryNeverProvisioned(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	g := e.Grant(e.ManageableEdge("disabled"), time.Hour)
	if _, err := e.Pool.Exec(ctx, `UPDATE identities SET status = 'disabled' WHERE id = $1`, e.User); err != nil {
		t.Fatal(err)
	}
	if err := w.Provision(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantBlocked) || r != string(domain.ReasonPolicyDenied) {
		t.Fatalf("grant %s/%s, want BLOCKED/POLICY_DENIED", s, r)
	}
	if n := e.Mock.Calls("Apply") + e.Mock.Calls("Inspect"); n != 0 {
		t.Fatalf("%d provider calls for a disabled beneficiary", n)
	}
}

// slowCancel holds CancelInvitation open so two jobs overlap on it.
type slowCancel struct {
	providers.Provider
	calls *atomic.Int32
}

func (s slowCancel) CancelInvitation(c context.Context, op providers.Operation, id string) (providers.OperationResult, error) {
	s.calls.Add(1)
	time.Sleep(300 * time.Millisecond)
	return s.Provider.CancelInvitation(c, op, id)
}

// A requester's rollback job and an admin force job on the same invited
// grant serialize on the APPLY operation's claim: the invitation is withdrawn
// at the provider once, never by both jobs at the same time.
func TestForceAndRollbackSerializeOnInvitation(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	id, _ := invite(t, e, w, "race")
	var calls atomic.Int32
	w.Providers[domain.ProviderMock] = slowCancel{Provider: e.Mock, calls: &calls}
	if _, err := e.Pool.Exec(ctx, `UPDATE grants SET state = 'REVOKING', version = version + 1 WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	run := func(fn func() error) chan error {
		done := make(chan error, 1)
		go func() {
			var snooze *river.JobSnoozeError
			for range 100 {
				err := fn()
				if !errors.As(err, &snooze) && !errors.Is(err, domain.ErrConcurrentStateChanged) {
					done <- err
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
			done <- errors.New("never settled")
		}()
		return done
	}
	a := run(func() error { return w.Revoke(ctx, id, jobs.RevokeRollback) })
	b := run(func() error { return w.RevokeJob(ctx, forceArgs(e, id)) })
	for _, ch := range []chan error{a, b} {
		if err := <-ch; err != nil {
			t.Fatal(err)
		}
	}
	if s, _ := e.State(id); s != string(domain.GrantRevoked) {
		t.Fatalf("grant %s, want REVOKED", s)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("CancelInvitation ran %d times, want once", n)
	}
}
