//go:build integration

package jobs_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers"
)

// laggingInspect is an eventually consistent provider read: Inspect does not
// yet show an edge that was just written.
type laggingInspect struct{ providers.Provider }

func (l laggingInspect) Inspect(c context.Context, t providers.Target) (providers.ObservedState, error) {
	o, err := l.Provider.Inspect(c, t)
	o.Present, o.Attributes = false, nil
	return o, err
}

// A step that read the grant before another actor moved it on must not act
// on that stale view once it wins the operation claim: the first APPLY
// already reached VERIFYING, so the stale step never writes again and never
// mistakes our own edge for someone else's (AMBIGUOUS_OWNERSHIP).
func TestStaleApplyAfterClaim(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	g := e.Grant(e.ManageableEdge("stale"), time.Hour)
	e.Mock.FailNext("Apply", errors.New("transient: throttled"))
	if err := w.Provision(ctx, g.ID); err == nil {
		t.Fatal("transient Apply failure not retried")
	}
	stale, err := e.Q.GetGrant(ctx, g.ID)
	if err != nil || stale.State != string(domain.GrantProvisioning) {
		t.Fatalf("grant %s %v, want PROVISIONING", stale.State, err)
	}
	e.Mock.ReadbackLag(1000)
	var snooze *river.JobSnoozeError
	if err := w.Provision(ctx, g.ID); !errors.As(err, &snooze) {
		t.Fatalf("want snooze in VERIFYING, got %v", err)
	}
	applies := e.Mock.Calls("Apply")

	sw := e.Worker(jobstest.Fast)
	sw.Providers = providers.Registry{domain.ProviderMock: laggingInspect{e.Mock}}
	if err := sw.ApplyStep(ctx, stale); !errors.Is(err, domain.ErrConcurrentStateChanged) {
		t.Fatalf("stale apply got %v, want a concurrent-change error", err)
	}
	if n := e.Mock.Calls("Apply"); n != applies {
		t.Fatalf("stale step called Apply (%d, want %d)", n, applies)
	}
	if s, r := e.State(g.ID); s != string(domain.GrantVerifying) || r != "" {
		t.Fatalf("grant %s/%s, want VERIFYING with no hold", s, r)
	}
	if s := e.Str(`SELECT state||':'||coalesce(lease_owner, '-') FROM provider_operations WHERE grant_id = $1`, g.ID); s != "SENT:-" {
		t.Fatalf("op %s, want SENT with the lease released", s)
	}
	e.Mock.ReadbackLag(0)
	if err := w.Provision(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.State(g.ID); s != string(domain.GrantActive) {
		t.Fatalf("grant %s, want ACTIVE", s)
	}
}
