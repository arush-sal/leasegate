//go:build integration

package jobs_test

import (
	"context"
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/observability"
)

// An approved scope with no registered adapter is never silently skipped by the periodic drift scan: it is
// reported as one OPEN drift event (deduplicated) and the leasegate_reconcile_scopes_skipped gauge, which
// returns to 0 once every approved scope is covered.
func TestProviderDriftReportsUncoveredScopes(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	w.Metrics = observability.NewMetrics(prometheus.NewRegistry())
	if _, err := e.Pool.Exec(ctx, `INSERT INTO approved_provider_scopes (provider, scope_key, external_id, status, approved_by,
		approved_at, protect_tag_key, protect_tag_value) VALUES ('aws', '111122223333', '111122223333', 'approved', $1, now(),
		'leasegate-protect', 'true')`, e.Admin); err != nil {
		t.Fatal(err)
	}
	for pass := range 2 {
		n, err := w.ProviderDrift(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := 1 - pass; n != want {
			t.Fatalf("pass %d: %d new drift events, want %d", pass, n, want)
		}
		if c := e.Count(`SELECT count(*) FROM drift_events WHERE provider = 'aws' AND edge_key = '111122223333' AND kind = $1
			AND review_status = 'OPEN'`, jobs.DriftScopeNotInspected); c != 1 {
			t.Fatalf("pass %d: %d SCOPE_NOT_INSPECTED events", pass, c)
		}
		if g := gauge(t, w.Metrics.ReconcileScopesSkipped); g != 1 {
			t.Fatalf("pass %d: scopes_skipped gauge %v", pass, g)
		}
	}
	if _, err := e.Pool.Exec(ctx, `DELETE FROM approved_provider_scopes WHERE provider = 'aws'`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.ProviderDrift(ctx); err != nil {
		t.Fatal(err)
	}
	if g := gauge(t, w.Metrics.ReconcileScopesSkipped); g != 0 {
		t.Fatalf("covered: scopes_skipped gauge %v", g)
	}
}

// Codex polish M: a failing adapter must not leak its error into the next, adapter-less scope: the AWS failure
// is reported against AWS and the uncovered EKS scope still gets its SCOPE_NOT_INSPECTED event.
func TestProviderDriftFailureDoesNotHideUncoveredScope(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast)
	w.Providers[domain.ProviderAWS] = e.Mock
	e.Mock.FailNext("Reconcile", errors.New("aws down"))
	if _, err := e.Pool.Exec(ctx, `INSERT INTO approved_provider_scopes (provider, scope_key, external_id, status, approved_by,
		approved_at, protect_tag_key, protect_tag_value, eks_config) VALUES
		('aws', '111122223333', '111122223333', 'approved', $1, now(), 'leasegate-protect', 'true', NULL),
		('eks', 'cluster-a', NULL, 'approved', $1, now(), 'leasegate-protect', 'true', '{}')`, e.Admin); err != nil {
		t.Fatal(err)
	}
	n, err := w.ProviderDrift(ctx)
	if err == nil || n != 1 {
		t.Fatalf("n = %d, err = %v; want 1 event and the aws error", n, err)
	}
	if got := err.Error(); got != "reconcile aws/111122223333: aws down" {
		t.Fatalf("err = %q", got)
	}
	if c := e.Count(`SELECT count(*) FROM drift_events WHERE provider = 'eks' AND edge_key = 'cluster-a' AND kind = $1`,
		jobs.DriftScopeNotInspected); c != 1 {
		t.Fatalf("%d eks SCOPE_NOT_INSPECTED events", c)
	}
}

func gauge(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	var m dto.Metric
	if err := g.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}
