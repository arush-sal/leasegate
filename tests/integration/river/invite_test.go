//go:build integration

package riverit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/mock"
)

// invite provisions a fresh grant to INVITED (pending invitation).
func invite(t *testing.T, e *jobstest.Env, w *jobs.Worker, name string) (id uuid.UUID, edge string) {
	t.Helper()
	e.Mock.Outcome(providers.OutcomeInvited)
	edge = e.ManageableEdge(name)
	g := e.Grant(edge, time.Hour)
	var snooze *river.JobSnoozeError
	if err := w.Provision(ctx, g.ID); !errors.As(err, &snooze) {
		t.Fatalf("want snooze while invited, got %v", err)
	}
	if s, _ := e.State(g.ID); s != string(domain.GrantInvited) {
		t.Fatalf("grant %s, want INVITED", s)
	}
	return g.ID, edge
}

func neverActive(t *testing.T, e *jobstest.Env, id uuid.UUID) {
	t.Helper()
	if n := e.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.verified'`, id); n != 0 {
		t.Fatal("grant was activated")
	}
	if n := e.Count(`SELECT count(*) FROM grants WHERE id = $1 AND activated_at IS NOT NULL`, id); n != 0 {
		t.Fatal("grant has an activation time")
	}
}

// Codex P1 #2 (T-13/T-14): rolling back an unaccepted invitation, on request
// cancellation or invitation timeout, cancels the broker-created invitation
// at the provider and proves it gone before REVOKED. A late Accept then
// creates no access, and the grant was never ACTIVE.
func TestInvitationRollbackCancelsInvitation(t *testing.T) {
	for name, rollback := range map[string]func(t *testing.T, e *jobstest.Env, id uuid.UUID){
		"requester cancel": func(t *testing.T, e *jobstest.Env, id uuid.UUID) {
			if err := e.Worker(jobstest.Fast).Revoke(ctx, id, jobs.RevokeRollback); err != nil {
				t.Fatal(err)
			}
		},
		"invitation timeout": func(t *testing.T, e *jobstest.Env, id uuid.UUID) {
			if _, err := e.Pool.Exec(ctx, `UPDATE invites SET deadline = now() - interval '1 second' WHERE grant_id = $1`, id); err != nil {
				t.Fatal(err)
			}
			w := e.Worker(jobstest.Fast)
			if res, err := w.Reconcile(ctx, insertClient(t, e)); err != nil || res.InvitesExpired != 1 {
				t.Fatalf("reconcile %+v %v", res, err)
			}
			if err := w.Revoke(ctx, id, jobs.RevokeRollback); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			id, edge := invite(t, e, e.Worker(jobstest.Fast), "inv-rb")
			rollback(t, e, id)
			if s, _ := e.State(id); s != string(domain.GrantRevoked) {
				t.Fatalf("rolled back invite %s, want REVOKED", s)
			}
			// The user accepts the old invitation afterwards: no access.
			if err := e.Mock.Accept(edge); !errors.Is(err, mock.ErrNoInvitation) {
				t.Fatalf("late accept: %v, want ErrNoInvitation (invitation still pending after rollback)", err)
			}
			if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); v.Present {
				t.Fatal("late accept created access")
			}
			if n := e.Mock.Calls("CancelInvitation"); n != 1 {
				t.Fatalf("CancelInvitation %d, want 1", n)
			}
			if s := e.Str(`SELECT state||':'||(cancelled_at IS NOT NULL) FROM invites WHERE grant_id = $1`, id); s != "CANCELLED:true" {
				t.Fatalf("invite %s, want CANCELLED with cancelled_at", s)
			}
			neverActive(t, e, id)
			if n := e.Mock.Calls("Revoke"); n != 0 {
				t.Fatalf("Revoke %d, want 0 (only the invitation is withdrawn)", n)
			}
			e.VerifyChain("grant", id)
		})
	}
}

// acceptOnCancel accepts the invitation instead of cancelling it: the user
// accepted after cancellation was requested, before the provider withdrew it.
type acceptOnCancel struct {
	providers.Provider
	m *mock.Provider
}

func (a acceptOnCancel) CancelInvitation(_ context.Context, op providers.Operation, _ string) (providers.OperationResult, error) {
	return providers.OperationResult{}, a.m.Accept(op.Target.EdgeKey)
}

// Spec 8.2 invariant 3 / T-14: an invite accepted after cancellation or
// timeout triggers an immediate safe rollback: the accepted edge is ours (the
// recorded INVITED outcome), so it is adopted and removed through the owned
// revoke path. The grant is REVOKED and was never ACTIVE.
func TestInviteAcceptedAfterCancellation(t *testing.T) {
	for name, race := range map[string]func(e *jobstest.Env, w *jobs.Worker, edge string){
		"before the rollback runs": func(e *jobstest.Env, _ *jobs.Worker, edge string) {
			if err := e.Mock.Accept(edge); err != nil {
				e.T.Fatal(err)
			}
		},
		"while the invitation is cancelled": func(e *jobstest.Env, w *jobs.Worker, _ string) {
			w.Providers = providers.Registry{domain.ProviderMock: acceptOnCancel{Provider: e.Mock, m: e.Mock}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			id, edge := invite(t, e, w, "inv-late")
			race(e, w, edge)
			if err := w.Revoke(ctx, id, jobs.RevokeRollback); err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(id); s != string(domain.GrantRevoked) {
				t.Fatalf("grant %s/%s, want REVOKED", s, r)
			}
			if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); v.Present {
				t.Fatal("accepted invitation left access behind")
			}
			if n := e.Mock.Calls("Revoke"); n != 1 {
				t.Fatalf("Revoke %d, want 1", n)
			}
			if s := e.Str(`SELECT state||':'||broker_created FROM provider_assignments WHERE edge_key = $1`, edge); s != "REMOVED_VERIFIED:true" {
				t.Fatalf("assignment %s", s)
			}
			neverActive(t, e, id)
		})
	}
}

// cancelIgnored reports success but never withdraws the invitation.
type cancelIgnored struct{ providers.Provider }

func (cancelIgnored) CancelInvitation(context.Context, providers.Operation, string) (providers.OperationResult, error) {
	return providers.OperationResult{Outcome: providers.OutcomeApplied}, nil
}

// Codex P1 #2: when cancellation cannot be verified (the provider still shows
// the invitation, cancellation fails permanently, or the guard denies the
// write on a now-protected target) the grant is held with an alert and is
// never REVOKED.
func TestInvitationCancelUnverifiedHeld(t *testing.T) {
	for name, c := range map[string]struct {
		setup   func(e *jobstest.Env, w *jobs.Worker, edge string)
		reason  domain.ReasonCode
		cancels int
	}{
		"invitation still pending": {func(e *jobstest.Env, w *jobs.Worker, _ string) {
			w.Providers = providers.Registry{domain.ProviderMock: cancelIgnored{e.Mock}}
		}, domain.ReasonRevokePermanentFailure, 0},
		"permanent failure": {func(e *jobstest.Env, _ *jobs.Worker, _ string) {
			e.Mock.FailNext("CancelInvitation", fmt.Errorf("Forbidden: %w", jobs.ErrPermanent))
		}, domain.ReasonRevokePermanentFailure, 1},
		"target now protected": {func(e *jobstest.Env, _ *jobs.Worker, edge string) {
			e.Resource(strings.TrimSuffix(edge, "/collaborator/alice"), true, "MANAGEABLE", time.Now())
		}, domain.ReasonRevokeGuardDenied, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			id, edge := invite(t, e, w, "inv-held")
			c.setup(e, w, edge)
			var cancel *river.JobCancelError
			if err := w.Revoke(ctx, id, jobs.RevokeRollback); !errors.As(err, &cancel) {
				s, r := e.State(id)
				t.Fatalf("want hold (job cancel), got %v (%s/%s)", err, s, r)
			}
			if s, r := e.State(id); s != string(domain.GrantRevoking) || r != string(c.reason) {
				t.Fatalf("grant %s/%s, want REVOKING/%s", s, r, c.reason)
			}
			if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2`, audit.TopicRevokeOverdue, id.String()); n != 1 {
				t.Fatalf("%d alerts, want 1", n)
			}
			if n := e.Mock.Calls("CancelInvitation"); n != c.cancels {
				t.Fatalf("CancelInvitation %d, want %d", n, c.cancels)
			}
			if s := e.Str(`SELECT state FROM invites WHERE grant_id = $1`, id); s == "CANCELLED" {
				t.Fatal("unverified cancellation recorded as CANCELLED")
			}
			neverActive(t, e, id)
		})
	}
}

// Codex P1 re-review #1 (SEC-003): while our invitation is pending, external
// automation adds the identical edge directly. A recorded INVITED outcome only
// proves an invitation was issued, not that this edge came from accepting it:
// without operation-bound evidence the edge is recorded OBSERVED, the grant is
// held AMBIGUOUS_OWNERSHIP with an alert, never ACTIVE, and the edge is never
// revoked, even by a later rollback.
func TestExternalEdgeWhileInvitedNotAdopted(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	id, edge := invite(t, e, w, "inv-direct")
	e.Mock.Seed(edge, expectedAttrs(e)) // external, identical, no creation evidence
	var cancel *river.JobCancelError
	if err := drive(t, w, id); !errors.As(err, &cancel) {
		s, r := e.State(id)
		t.Fatalf("want ambiguous hold (job cancel), got %v (%s/%s)", err, s, r)
	}
	if s, r := e.State(id); s != string(domain.GrantInvited) || r != string(domain.ReasonAmbiguousOwnership) {
		t.Fatalf("grant %s/%s, want INVITED/AMBIGUOUS_OWNERSHIP", s, r)
	}
	if s := e.Str(`SELECT state FROM invites WHERE grant_id = $1`, id); s != "PENDING" {
		t.Fatalf("invite %s, want PENDING (never recorded accepted)", s)
	}
	if s := e.Str(`SELECT state||':'||broker_created||':'||removable FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false:false" {
		t.Fatalf("assignment %q, want OBSERVED:false:false", s)
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2 AND payload->>'reason' = $3`,
		audit.TopicGrantAtRisk, id.String(), string(domain.ReasonAmbiguousOwnership)); n != 1 {
		t.Fatalf("%d ambiguous-ownership alerts, want 1", n)
	}
	neverActive(t, e, id)
	if err := w.Revoke(ctx, id, jobs.RevokeRollback); !errors.As(err, &cancel) {
		s, r := e.State(id)
		t.Fatalf("rollback: want hold, got %v (%s/%s)", err, s, r)
	}
	if s, _ := e.State(id); s == string(domain.GrantRevoked) {
		t.Fatal("rollback REVOKED a grant whose edge is external")
	}
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
		t.Fatal("external edge was revoked")
	}
}

// Codex P1 re-review #2 residual: external automation adds the identical
// edge directly while our invitation is still pending, so the grant is held
// INVITED/AMBIGUOUS_OWNERSHIP (APPLY op AMBIGUOUS). Rollback, on requester
// cancel or invitation timeout, still withdraws our recorded invitation (a
// later Accept creates nothing), holds the present edge as ambiguous, never
// revokes it, and the grant is never REVOKED or ACTIVE.
func TestExternalEdgeWhileInvitedRollbackCancelsInvitation(t *testing.T) {
	for name, expire := range map[string]bool{"requester cancel": false, "invitation timeout": true} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			id, edge := invite(t, e, w, "inv-direct-rb")
			e.Mock.DirectAdd(edge, expectedAttrs(e)) // keeps our pending invitation
			var cancel *river.JobCancelError
			if err := drive(t, w, id); !errors.As(err, &cancel) {
				s, r := e.State(id)
				t.Fatalf("want ambiguous hold, got %v (%s/%s)", err, s, r)
			}
			if s := e.Str(`SELECT state FROM provider_operations WHERE grant_id = $1 AND kind = 'APPLY'`, id); s != "AMBIGUOUS" {
				t.Fatalf("APPLY op %s, want AMBIGUOUS", s)
			}
			if expire {
				if _, err := e.Pool.Exec(ctx, `UPDATE invites SET deadline = now() - interval '1 second' WHERE grant_id = $1`, id); err != nil {
					t.Fatal(err)
				}
				if res, err := w.Reconcile(ctx, insertClient(t, e)); err != nil || res.InvitesExpired != 1 {
					t.Fatalf("reconcile %+v %v", res, err)
				}
			}
			for _, op := range []string{jobs.RevokeRollback, ""} { // rollback, then an operator retry
				if err := w.Revoke(ctx, id, op); !errors.As(err, &cancel) {
					s, r := e.State(id)
					t.Fatalf("revoke %q: want hold, got %v (%s/%s)", op, err, s, r)
				}
				if n := e.Mock.Calls("CancelInvitation"); op == jobs.RevokeRollback && n != 1 {
					t.Fatalf("CancelInvitation %d after rollback, want 1", n)
				}
			}
			if err := e.Mock.Accept(edge); !errors.Is(err, mock.ErrNoInvitation) {
				t.Fatalf("late Accept: %v, want ErrNoInvitation", err)
			}
			if s, r := e.State(id); s != string(domain.GrantRevokeOverdue) || r != string(domain.ReasonAmbiguousOwnership) {
				t.Fatalf("grant %s/%s, want REVOKE_OVERDUE/AMBIGUOUS_OWNERSHIP", s, r)
			}
			if s := e.Str(`SELECT state||':'||broker_created||':'||removable FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false:false" {
				t.Fatalf("assignment %q, want OBSERVED:false:false", s)
			}
			if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
				t.Fatal("external edge was revoked")
			}
			neverActive(t, e, id)
		})
	}
}

// withdrawnEvidence is a provider whose readback attributes any present edge
// to the APPLY op, as if it came from our invitation.
type withdrawnEvidence struct{ providers.Provider }

func (p withdrawnEvidence) VerifyApply(c context.Context, op providers.Operation) (providers.Verification, error) {
	v, err := p.Provider.VerifyApply(c, op)
	if v.Observed.Present {
		v.Observed.CreatedByOperation = op.ID
	}
	return v, err
}

// Codex P1 re-review #4 (SEC-003): rollback withdrew our invitation, then the
// readback failed transiently. An identical edge that appears afterwards
// cannot have come from the withdrawn invitation: the retry records it
// OBSERVED and holds REVOKE_OVERDUE/AMBIGUOUS_OWNERSHIP with an alert, and
// never adopts or revokes it, even if the provider attributes it to our op.
func TestWithdrawnInvitationEdgeNotAdopted(t *testing.T) {
	for name, wrap := range map[string]func(providers.Provider) providers.Provider{
		"no creation evidence":   func(p providers.Provider) providers.Provider { return p },
		"creation evidence (op)": func(p providers.Provider) providers.Provider { return withdrawnEvidence{p} },
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			id, edge := invite(t, e, w, "inv-withdrawn")
			w.Providers = providers.Registry{domain.ProviderMock: wrap(e.Mock)}
			e.Mock.FailNext("VerifyRevoke", errors.New("transient readback"))
			if err := w.Revoke(ctx, id, jobs.RevokeRollback); err == nil {
				t.Fatal("transient readback error not retried")
			}
			if n := e.Mock.Calls("CancelInvitation"); n != 1 {
				t.Fatalf("CancelInvitation %d, want 1", n)
			}
			e.Mock.Seed(edge, expectedAttrs(e)) // external admin adds the same collaborator
			var cancel *river.JobCancelError
			if err := w.Revoke(ctx, id, ""); !errors.As(err, &cancel) {
				s, r := e.State(id)
				t.Fatalf("retry: want hold, got %v (%s/%s)", err, s, r)
			}
			if s, r := e.State(id); s != string(domain.GrantRevokeOverdue) || r != string(domain.ReasonAmbiguousOwnership) {
				t.Fatalf("grant %s/%s, want REVOKE_OVERDUE/AMBIGUOUS_OWNERSHIP", s, r)
			}
			if s := e.Str(`SELECT state||':'||broker_created FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false" {
				t.Fatalf("assignment %q, want OBSERVED:false", s)
			}
			if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2`, audit.TopicRevokeOverdue, id.String()); n != 1 {
				t.Fatalf("%d alerts, want 1", n)
			}
			if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
				t.Fatal("external edge was adopted and revoked")
			}
			neverActive(t, e, id)
		})
	}
}

// otherInvitation is a provider whose revoke readback shows a pending
// invitation other than the one recorded for the grant.
type otherInvitation struct{ providers.Provider }

func (p otherInvitation) VerifyRevoke(c context.Context, op providers.Operation) (providers.Verification, error) {
	v, err := p.Provider.VerifyRevoke(c, op)
	v.Observed.Invitation = "inv-someone-else"
	return v, err
}

// Codex P1 re-review #2: rollback is REVOKED only when readback shows no
// pending invitation at all; one with a different id fails closed (held with
// an alert).
func TestRollbackOtherPendingInvitationHeld(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	id, _ := invite(t, e, w, "inv-other")
	w.Providers = providers.Registry{domain.ProviderMock: otherInvitation{e.Mock}}
	var cancel *river.JobCancelError
	if err := w.Revoke(ctx, id, jobs.RevokeRollback); !errors.As(err, &cancel) {
		s, r := e.State(id)
		t.Fatalf("want hold, got %v (%s/%s)", err, s, r)
	}
	if s, _ := e.State(id); s != string(domain.GrantRevoking) {
		t.Fatalf("grant %s, want REVOKING (held)", s)
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2`, audit.TopicRevokeOverdue, id.String()); n != 1 {
		t.Fatalf("%d alerts, want 1", n)
	}
}

// Codex P1 re-review #2/#5: Apply issued the invitation but its result was
// lost (op SENT, no outcome). If the retry then finds the target protected or
// Apply fails permanently, the invitation is still ours and still pending: it
// is recorded (INVITED, invite row) instead of being closed NOT_APPLIED and
// BLOCKED, so a later Accept yields a tracked, expiring grant, never
// unenforced access. With no operation-bound evidence the pending invitation
// cannot be proven ours: the grant is held AMBIGUOUS_OWNERSHIP with an alert.
func TestLostInviteResult(t *testing.T) {
	for name, c := range map[string]struct {
		retry      func(e *jobstest.Env, edge string)
		noEvidence bool
	}{
		"target now protected": {retry: func(e *jobstest.Env, edge string) {
			e.Resource(strings.TrimSuffix(edge, "/collaborator/alice"), true, "MANAGEABLE", time.Now())
		}},
		"permanent failure": {retry: func(e *jobstest.Env, _ string) {
			e.Mock.FailNext("Apply", fmt.Errorf("org policy: %w", providers.ErrPermanent))
		}},
		"no creation evidence": {retry: func(*jobstest.Env, string) {}, noEvidence: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			e.Mock.Outcome(providers.OutcomeInvited)
			edge := e.ManageableEdge("inv-lost")
			g := e.Grant(edge, time.Hour)
			w.Providers = providers.Registry{domain.ProviderMock: &lostResult{Provider: e.Mock, noEvidence: c.noEvidence}}
			if err := w.Provision(ctx, g.ID); err == nil {
				t.Fatal("lost Apply result not retried")
			}
			pending, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge})
			if pending.Invitation == "" {
				t.Fatal("setup: no pending invitation")
			}
			c.retry(e, edge)
			err := w.Provision(ctx, g.ID)
			if op := e.Str(`SELECT state FROM provider_operations WHERE grant_id = $1`, g.ID); op == "NOT_APPLIED" {
				t.Fatal("op with a pending invitation closed NOT_APPLIED")
			}
			if s, _ := e.State(g.ID); s == string(domain.GrantBlocked) {
				t.Fatal("grant BLOCKED with our invitation pending")
			}
			if c.noEvidence {
				var cancel *river.JobCancelError
				if !errors.As(err, &cancel) {
					t.Fatalf("want hold, got %v", err)
				}
				if s, r := e.State(g.ID); s != string(domain.GrantProvisioning) || r != string(domain.ReasonAmbiguousOwnership) {
					t.Fatalf("grant %s/%s, want PROVISIONING/AMBIGUOUS_OWNERSHIP", s, r)
				}
				if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2`, audit.TopicGrantAtRisk, g.ID.String()); n != 1 {
					t.Fatalf("%d alerts, want 1", n)
				}
				if n := e.Mock.Calls("Apply"); n != 1 {
					t.Fatalf("Apply %d, want 1 (no write over an unproven invitation)", n)
				}
				return
			}
			var snooze *river.JobSnoozeError
			if !errors.As(err, &snooze) {
				t.Fatalf("want snooze while invited, got %v", err)
			}
			if s, _ := e.State(g.ID); s != string(domain.GrantInvited) {
				t.Fatalf("grant %s, want INVITED", s)
			}
			if s := e.Str(`SELECT o.state||':'||o.outcome||':'||i.provider_invitation_id||':'||i.state FROM provider_operations o
				JOIN invites i ON i.grant_id = o.grant_id WHERE o.grant_id = $1`, g.ID); s != "SENT:INVITED:"+pending.Invitation+":PENDING" {
				t.Fatalf("op/invite %q, want the pending invitation recorded", s)
			}
			if n := e.Mock.Calls("Apply"); n != 1 {
				t.Fatalf("Apply %d, want 1", n)
			}
			if err := e.Mock.Accept(edge); err != nil {
				t.Fatal(err)
			}
			if err := drive(t, w, g.ID); err != nil {
				t.Fatal(err)
			}
			if n := e.Count(`SELECT count(*) FROM grants WHERE id = $1 AND state = 'ACTIVE' AND expires_at IS NOT NULL`, g.ID); n != 1 {
				s, r := e.State(g.ID)
				t.Fatalf("accepted invitation: grant %s/%s, want ACTIVE with an expiry", s, r)
			}
		})
	}
}

// Codex P1 re-review #5: Apply issues the invitation and then fails
// permanently. The failure alone never closes the op NOT_APPLIED: readback
// shows our pending invitation, so it is recorded INVITED (tracked) instead
// of the grant being BLOCKED with the invitation left behind.
func TestPermanentFailureAfterInviteTracked(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	e.Mock.Outcome(providers.OutcomeInvited)
	edge := e.ManageableEdge("inv-perm")
	g := e.Grant(edge, time.Hour)
	w.Providers = providers.Registry{domain.ProviderMock: &lostResult{Provider: e.Mock, permanent: true}}
	var snooze *river.JobSnoozeError
	if err := w.Provision(ctx, g.ID); !errors.As(err, &snooze) {
		s, r := e.State(g.ID)
		t.Fatalf("want snooze while invited, got %v (%s/%s)", err, s, r)
	}
	if s := e.Str(`SELECT o.state||':'||o.outcome||':'||i.state FROM provider_operations o JOIN invites i ON i.grant_id = o.grant_id
		WHERE o.grant_id = $1`, g.ID); s != "SENT:INVITED:PENDING" {
		t.Fatalf("op/invite %q, want SENT:INVITED:PENDING", s)
	}
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply %d, want 1", n)
	}
}

// externalInvitation shows someone else's pending invitation on the target.
type externalInvitation struct{ providers.Provider }

func (p externalInvitation) Inspect(c context.Context, t providers.Target) (providers.ObservedState, error) {
	o, err := p.Provider.Inspect(c, t)
	o.Invitation = "inv-external"
	return o, err
}

// A pending invitation that is not ours is on the target before our write:
// no Apply over it (a provider may hand back the existing invitation as if
// ours, and rollback would then cancel it). The grant is held
// AMBIGUOUS_OWNERSHIP with an alert.
func TestExternalPendingInvitationBeforeApplyHeld(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	e.Mock.Outcome(providers.OutcomeInvited)
	g := e.Grant(e.ManageableEdge("inv-ext-pending"), time.Hour)
	w.Providers = providers.Registry{domain.ProviderMock: externalInvitation{e.Mock}}
	var cancel *river.JobCancelError
	if err := w.Provision(ctx, g.ID); !errors.As(err, &cancel) {
		s, r := e.State(g.ID)
		t.Fatalf("want hold, got %v (%s/%s)", err, s, r)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantProvisioning) || r != string(domain.ReasonAmbiguousOwnership) {
		t.Fatalf("grant %s/%s, want PROVISIONING/AMBIGUOUS_OWNERSHIP", s, r)
	}
	if s := e.Str(`SELECT state FROM provider_operations WHERE grant_id = $1`, g.ID); s != "NOT_APPLIED" {
		t.Fatalf("op %s, want NOT_APPLIED", s)
	}
	if n := e.Mock.Calls("Apply"); n != 0 {
		t.Fatalf("Apply %d, want 0", n)
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2`, audit.TopicGrantAtRisk, g.ID.String()); n != 1 {
		t.Fatalf("%d alerts, want 1", n)
	}
}
