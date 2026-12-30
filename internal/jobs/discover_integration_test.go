//go:build integration

package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/mock"
)

// flipDuring changes the scope's protect tag while the provider read of chunk number at (1-based) is in flight.
type flipDuring struct {
	*mock.Provider
	at    int32
	calls *atomic.Int32
	flip  func()
}

func (f flipDuring) Discover(ctx context.Context, s providers.Scope, cursor string) ([]providers.Resource, string, error) {
	out, next, err := f.Provider.Discover(ctx, s, cursor)
	if f.calls.Add(1) == f.at {
		f.flip()
	}
	return out, next, err
}

// slowPages takes delay per chunk and fails every read of scope fail.
type slowPages struct {
	*mock.Provider
	delay time.Duration
	fail  string
}

func (p slowPages) Discover(ctx context.Context, s providers.Scope, cursor string) ([]providers.Resource, string, error) {
	if s.ScopeKey == p.fail {
		return nil, "", errors.New("provider unavailable")
	}
	time.Sleep(p.delay)
	return p.Provider.Discover(ctx, s, cursor)
}

func addResources(e *jobstest.Env, scope string, n int) {
	for i := range n {
		e.Mock.AddResource(scope, providers.Resource{Key: fmt.Sprintf("mock/%s/r%02d", scope, i), Kind: "resource", Tags: map[string]string{}})
	}
}

// A chunk that read its selector before the protect tag changed must not write evidence computed with the old
// selector, and the pass restarts from the beginning.
func TestDiscoverRejectsStaleSelector(t *testing.T) {
	e := jobstest.New(t, "")
	ctx := context.Background()
	e.Mock.PageSize = 1
	addResources(e, jobstest.Scope, 2)
	first, second := "mock/"+jobstest.Scope+"/r00", "mock/"+jobstest.Scope+"/r01"
	w := e.Worker(jobstest.Fast)
	w.Providers = providers.Registry{domain.ProviderMock: flipDuring{Provider: e.Mock, at: 2, calls: new(atomic.Int32), flip: func() {
		if _, err := e.Pool.Exec(ctx, `UPDATE approved_provider_scopes SET protect_tag_value = 'other' WHERE scope_key = $1`, jobstest.Scope); err != nil {
			t.Error(err)
		}
	}}}
	if err := w.Discover(ctx); err == nil {
		t.Fatal("discovery with a stale selector: want error")
	}
	if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key = $1`, second); n != 0 {
		t.Fatalf("stale evidence written: %d rows", n)
	}
	id := e.ScopeID(jobstest.Scope)
	if s := e.Str(`SELECT cursor || '|' || coalesce(last_error, '') FROM scope_discovery WHERE scope_id = $1`, id); s !=
		"|the scope's protect tag changed during discovery; evidence discarded, the pass restarts" {
		t.Fatalf("discovery status %q, want the pass restarted with the error recorded", s)
	}
	w.Providers = providers.Registry{domain.ProviderMock: e.Mock}
	e.Rediscover(w)
	if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key IN ($1, $2) AND observed_at > now() - interval '1 minute'
		AND tag_evidence->'protect_tag'->>$3 = 'other'`, first, second, jobstest.ProtectKey); n != 2 {
		t.Fatalf("rediscovery wrote %d rows with the new selector", n)
	}
	if n := e.Count(`SELECT count(*) FROM scope_discovery WHERE scope_id = $1 AND last_error IS NULL AND last_pass_completed_at IS NOT NULL`, id); n != 1 {
		t.Fatal("a successful pass did not clear the error and record completion")
	}
}

// A scope job commits each chunk in its own transaction and persists the cursor; once its budget is spent it
// snoozes (immediately available, no attempt used) and the next run resumes. A resource not seen keeps its old
// observed_at.
func TestDiscoverScopeCheckpoints(t *testing.T) {
	e := jobstest.New(t, "")
	ctx := context.Background()
	e.Mock.PageSize = 2
	addResources(e, jobstest.Scope, 7)
	gone := "mock/" + jobstest.Scope + "/gone"
	old := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	e.Resource(gone, false, "", old)
	o := jobstest.Fast
	o.DiscoveryBudget = time.Nanosecond // one chunk per run
	w := e.Worker(o)
	id := e.ScopeID(jobstest.Scope)
	runs := 0
	for {
		err := w.DiscoverScope(ctx, id)
		runs++
		if err == nil {
			break
		}
		var snooze *river.JobSnoozeError
		if !errors.As(err, &snooze) || snooze.Duration != 0 || runs > 4 {
			t.Fatalf("run %d: %v, want an immediate snooze", runs, err)
		}
		if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key LIKE 'mock/acct-1/r%'`); n != 2*runs {
			t.Fatalf("run %d committed %d resources, want %d", runs, n, 2*runs)
		}
		if s := e.Str(`SELECT cursor FROM scope_discovery WHERE scope_id = $1 AND last_pass_started_at IS NOT NULL
			AND last_pass_completed_at IS NULL`, id); s != strconv.Itoa(2*runs) {
			t.Fatalf("run %d cursor %q", runs, s)
		}
	}
	if runs != 4 {
		t.Fatalf("%d runs, want 4", runs)
	}
	if n := e.Count(`SELECT count(*) FROM scope_discovery WHERE scope_id = $1 AND cursor = '' AND last_error IS NULL
		AND last_pass_completed_at >= last_pass_started_at`, id); n != 1 {
		t.Fatal("completed pass not recorded")
	}
	if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key LIKE 'mock/acct-1/r%'`); n != 7 {
		t.Fatalf("%d resources after the pass", n)
	}
	if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key = $1 AND observed_at = $2`, gone, old); n != 1 {
		t.Fatal("a resource no longer discovered must keep its old observed_at")
	}
}

// A protect tag change between chunks restarts the pass: earlier chunks were read with the old selector.
func TestDiscoverRestartsAfterProtectTagChange(t *testing.T) {
	e := jobstest.New(t, "")
	ctx := context.Background()
	e.Mock.PageSize = 2
	addResources(e, jobstest.Scope, 5)
	o := jobstest.Fast
	o.DiscoveryBudget = time.Nanosecond
	w := e.Worker(o)
	id := e.ScopeID(jobstest.Scope)
	var snooze *river.JobSnoozeError
	if err := w.DiscoverScope(ctx, id); !errors.As(err, &snooze) {
		t.Fatalf("first chunk: %v", err)
	}
	if _, err := e.Pool.Exec(ctx, `UPDATE approved_provider_scopes SET protect_tag_value = 'other' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if err := w.DiscoverScope(ctx, id); !errors.As(err, &snooze) {
		t.Fatalf("restarted chunk: %v", err)
	}
	if s := e.Str(`SELECT cursor || '|' || pass_protect_tag_value FROM scope_discovery WHERE scope_id = $1`, id); s != "2|other" {
		t.Fatalf("status %q, want the pass restarted with the new selector", s)
	}
	if s := e.Str(`SELECT tag_evidence->'protect_tag'->>$1 FROM protected_resources WHERE key = 'mock/acct-1/r00'`, jobstest.ProtectKey); s != "other" {
		t.Fatalf("first chunk evidence selector %q, want recomputed", s)
	}
}

// The tick fans out one job per approved scope. Each job keeps within its budget (snoozing, never timing out),
// a failing scope retries on its own without blocking the others, a second tick does not duplicate a queued
// scope job, and the discovery metrics reflect it all.
func TestDiscoverFanOut(t *testing.T) {
	e := jobstest.New(t, "")
	other, bad := e.MockScope("acct-2"), e.MockScope("acct-bad")
	e.Mock.PageSize = 1
	addResources(e, jobstest.Scope, 10)
	addResources(e, "acct-2", 10)
	o := jobstest.Fast
	o.DiscoveryBudget = 120 * time.Millisecond // ~3 chunks of 50ms per run
	o.Backoff = func(int) time.Duration { return time.Minute }
	w := e.Worker(o)
	w.Providers = providers.Registry{domain.ProviderMock: slowPages{Provider: e.Mock, delay: 50 * time.Millisecond, fail: "acct-bad"}}
	jobstest.Start(t, w)
	e.Insert(jobs.DiscoverArgs{}, nil)
	jobstest.Eventually(t, 30*time.Second, "both healthy scopes fully discovered", func() bool {
		return e.Count(`SELECT count(*) FROM scope_discovery WHERE last_pass_completed_at IS NOT NULL`) == 2
	})
	jobstest.Eventually(t, 10*time.Second, "failing scope recorded", func() bool {
		return e.Count(`SELECT count(*) FROM scope_discovery WHERE scope_id = $1 AND last_error = 'provider unavailable'`, bad) == 1
	})
	for _, id := range []any{e.ScopeID(jobstest.Scope), other} {
		jobstest.Eventually(t, 10*time.Second, "healthy scope job completed", func() bool {
			return e.Str(`SELECT state FROM river_job WHERE kind = 'discover_one_scope' AND args->>'scope_id' = $1::text`, id) == "completed"
		})
		if s := e.Str(`SELECT (coalesce((metadata->>'snoozes')::int, 0) >= 2) || ':' || coalesce(array_length(errors, 1), 0)
			FROM river_job WHERE kind = 'discover_one_scope' AND args->>'scope_id' = $1::text`, id); s != "true:0" {
			t.Fatalf("scope job %s: %q, want completed after snoozes without errors", id, s)
		}
	}
	e.Insert(jobs.DiscoverArgs{}, nil)
	jobstest.Eventually(t, 10*time.Second, "second tick", func() bool {
		return e.Count(`SELECT count(*) FROM river_job WHERE kind = 'discover_scope' AND state = 'completed'`) == 2
	})
	if n := e.Count(`SELECT count(*) FROM river_job WHERE kind = 'discover_one_scope' AND args->>'scope_id' = $1::text`, bad); n != 1 {
		t.Fatalf("%d jobs for the failing scope, want its one retrying job", n)
	}

	reg := prometheus.NewPedanticRegistry()
	observability.RegisterDiscoveryCollector(reg, e.Pool)
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range fams {
		for _, m := range f.GetMetric() {
			scope := ""
			for _, l := range m.GetLabel() {
				if l.GetName() == "scope" {
					scope = l.GetValue()
				}
			}
			got[f.GetName()+"/"+scope] = m.GetGauge().GetValue()
		}
	}
	const success, failing = "leasegate_scope_discovery_last_success_timestamp_seconds/", "leasegate_scope_discovery_failing/"
	if got[success+jobstest.Scope] < float64(time.Now().Add(-time.Minute).Unix()) || got[success+"acct-bad"] != 0 ||
		got[failing+jobstest.Scope] != 0 || got[failing+"acct-bad"] != 1 || len(got) != 6 {
		t.Fatalf("discovery metrics %v", got)
	}
}
