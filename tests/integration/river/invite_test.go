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
