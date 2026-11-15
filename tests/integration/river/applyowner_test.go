//go:build integration

package riverit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

// assertNotAdopted checks the SEC-003 hold on an edge LeaseGate cannot prove
// it created: recorded OBSERVED (never owned, never removable), the grant held
// PROVISIONING/AMBIGUOUS_OWNERSHIP with an at-risk alert, never activated, and
// the external edge untouched.
func assertNotAdopted(t *testing.T, e *jobstest.Env, g uuid.UUID, edge string, applies int) {
	t.Helper()
	if s, r := e.State(g); s != string(domain.GrantProvisioning) || r != string(domain.ReasonAmbiguousOwnership) {
		t.Fatalf("grant %s/%s, want PROVISIONING/AMBIGUOUS_OWNERSHIP", s, r)
	}
	if s := e.Str(`SELECT state||':'||broker_created||':'||removable FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false:false" {
		t.Fatalf("assignment %q, want OBSERVED:false:false", s)
	}
	if n := e.Count(`SELECT count(*) FROM grants WHERE activated_at IS NOT NULL OR state = 'ACTIVE'`); n != 0 {
		t.Fatal("grant on an unowned edge was activated")
	}
	if n := e.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.verified'`, g); n != 0 {
		t.Fatal("grant on an unowned edge was verified")
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE topic = $1 AND key = $2 AND payload->>'reason' = $3`,
		audit.TopicGrantAtRisk, g.String(), string(domain.ReasonAmbiguousOwnership)); n != 1 {
		t.Fatalf("%d ambiguous-ownership alerts, want 1", n)
	}
	if n := e.Mock.Calls("Apply"); n != applies {
		t.Fatalf("Apply %d, want %d", n, applies)
	}
	if v, _ := e.Mock.Inspect(ctx, providers.Target{EdgeKey: edge}); !v.Present || e.Mock.Calls("Revoke") != 0 {
		t.Fatal("external edge was touched")
	}
}

// Codex P1 #1, window (i): Apply fails before writing (transient error; the
// SENT marker is persisted, no result recorded). External automation then
// creates an attribute-identical edge. Neither the job's retry nor
// stale-operation recovery may adopt it as broker-owned.
func TestApplyFailedThenExternalEdgeNotAdopted(t *testing.T) {
	for name, retry := range map[string]func(w *jobs.Worker, g, op uuid.UUID) error{
		"job retry": func(w *jobs.Worker, g, _ uuid.UUID) error { return w.Provision(ctx, g) },
		"recovery":  func(w *jobs.Worker, _, op uuid.UUID) error { return w.Recover(ctx, op) },
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			edge := e.ManageableEdge("apply-failed")
			g := e.Grant(edge, time.Hour)
			e.Mock.FailNext("Apply", errors.New("transient: connection refused"))
			if err := w.Provision(ctx, g.ID); err == nil {
				t.Fatal("transient Apply failure not retried")
			}
			if s := e.Str(`SELECT state FROM provider_operations WHERE grant_id = $1`, g.ID); s != "SENT" {
				t.Fatalf("op %s, want SENT", s)
			}
			opID := uuid.MustParse(e.Str(`SELECT id::text FROM provider_operations WHERE grant_id = $1`, g.ID))
			e.Mock.Seed(edge, expectedAttrs(e)) // external automation, identical attributes
			var cancel *river.JobCancelError
			if err := retry(w, g.ID, opID); !errors.As(err, &cancel) {
				s, r := e.State(g.ID)
				t.Fatalf("want ambiguous hold (job cancel), got %v (%s/%s)", err, s, r)
			}
			assertNotAdopted(t, e, g.ID, edge, 1)
			if s := e.Str(`SELECT state FROM provider_operations WHERE grant_id = $1`, g.ID); s != "AMBIGUOUS" {
				t.Fatalf("op %s, want AMBIGUOUS", s)
			}
		})
	}
}

// Codex P1 #1, window (ii): the worker dies after persisting the SENT marker
// but before the provider call. An attribute-identical external edge then
// appears; recovery holds the grant instead of adopting it.
func TestCrashBeforeApplyExternalEdgeNotAdopted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mock.json")
	e := jobstest.New(t, path)
	edge := e.ManageableEdge("crash-before")
	g := e.Grant(edge, time.Hour)
	e.Insert(jobs.ProvisionArgs{GrantID: g.ID}, nil)

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperCrashBeforeApply$", "-test.v") //nolint:gosec // G204: re-runs this test binary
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
		if !errors.As(err, &ee) || ee.ExitCode() != 4 {
			t.Fatalf("helper exit %v, want 4 (died in BeforeApply)", err)
		}
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("helper never reached Apply")
	}
	if s := e.Str(`SELECT state FROM provider_operations`); s != "SENT" {
		t.Fatalf("op %s, want SENT (marker persisted, write never sent)", s)
	}
	if n := e.Mock.Calls("Apply"); n != 0 {
		t.Fatalf("Apply %d, want 0", n)
	}
	e.Mock.Seed(edge, expectedAttrs(e))
	o := jobstest.Fast
	o.ReconcileEvery, o.JobTimeout, o.RescueAfter = 500*time.Millisecond, 2*time.Second, 3*time.Second
	jobstest.Start(t, e.Worker(o))
	jobstest.Eventually(t, 60*time.Second, "ambiguous hold", func() bool {
		_, r := e.State(g.ID)
		return r == string(domain.ReasonAmbiguousOwnership)
	})
	time.Sleep(time.Second) // give a wrong adoption the chance to happen
	assertNotAdopted(t, e, g.ID, edge, 0)
}

// TestHelperCrashBeforeApply is the worker process
// TestCrashBeforeApplyExternalEdgeNotAdopted kills.
func TestHelperCrashBeforeApply(t *testing.T) {
	if os.Getenv("LG_HELPER") != "1" {
		t.Skip("helper process")
	}
	e := jobstest.Attach(t, os.Getenv("LG_DSN"), os.Getenv("LG_MOCK"))
	e.Mock.BeforeApply = func(providers.Operation) { os.Exit(4) }
	jobstest.Start(t, e.Worker(jobstest.Fast))
	select {}
}

// lostResult wraps the mock: Apply writes, then the result is lost (a
// timeout after the write). With noEvidence it is also a provider that
// cannot attribute an edge to the operation that created it.
type lostResult struct {
	providers.Provider
	noEvidence bool
	permanent  bool // the lost result is reported as a permanent error
}

func (l *lostResult) Apply(c context.Context, op providers.Operation) (providers.OperationResult, error) {
	if _, err := l.Provider.Apply(c, op); err != nil {
		return providers.OperationResult{}, err
	}
	if l.permanent {
		return providers.OperationResult{}, fmt.Errorf("rejected after write: %w", providers.ErrPermanent)
	}
	return providers.OperationResult{}, errors.New("transient: timeout awaiting response")
}

func (l *lostResult) Inspect(c context.Context, t providers.Target) (providers.ObservedState, error) {
	o, err := l.Provider.Inspect(c, t)
	if l.noEvidence {
		o.CreatedByOperation = uuid.Nil
	}
	return o, err
}

func (l *lostResult) VerifyApply(c context.Context, op providers.Operation) (providers.Verification, error) {
	v, err := l.Provider.VerifyApply(c, op)
	if l.noEvidence {
		v.Observed.CreatedByOperation = uuid.Nil
	}
	return v, err
}

// Codex P1 #1, window (iii) in process: Apply wrote but its result was lost.
// With operation-bound creation evidence the retry adopts the edge (one
// write, owned, ACTIVE); a provider without such evidence cannot prove the
// write was ours, so the grant is held instead.
func TestApplyResultLost(t *testing.T) {
	for name, noEvidence := range map[string]bool{"creation evidence": false, "no evidence": true} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			edge := e.ManageableEdge("lost")
			g := e.Grant(edge, time.Hour)
			lost := &lostResult{Provider: e.Mock, noEvidence: noEvidence}
			w.Providers = providers.Registry{domain.ProviderMock: lost}
			if err := w.Provision(ctx, g.ID); err == nil {
				t.Fatal("lost Apply result not retried")
			}
			lost.Provider = e.Mock // the retry's own calls succeed
			err := drive(t, w, g.ID)
			if noEvidence {
				var cancel *river.JobCancelError
				if !errors.As(err, &cancel) {
					t.Fatalf("want ambiguous hold, got %v", err)
				}
				assertNotAdopted(t, e, g.ID, edge, 1)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(g.ID); s != string(domain.GrantActive) {
				t.Fatalf("grant %s/%s, want ACTIVE", s, r)
			}
			if n := e.Mock.Calls("Apply"); n != 1 {
				t.Fatalf("Apply %d, want 1", n)
			}
			if n := e.Count(`SELECT count(*) FROM provider_assignments a JOIN provider_operations o ON o.id = a.created_by_operation_id
				WHERE a.broker_created AND a.state = 'PRESENT_VERIFIED' AND o.state = 'CONFIRMED' AND o.outcome = 'APPLIED'`); n != 1 {
				t.Fatal("edge not recorded as created by the confirmed APPLY")
			}
		})
	}
}
