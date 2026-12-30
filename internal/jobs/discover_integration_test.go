//go:build integration

package jobs_test

import (
	"context"
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/mock"
)

// flipDuring changes the scope's protect tag while the provider read is in flight.
type flipDuring struct {
	*mock.Provider
	flip func()
}

func (f flipDuring) Discover(ctx context.Context, s providers.Scope, cursor string) ([]providers.Resource, string, error) {
	out, next, err := f.Provider.Discover(ctx, s, cursor)
	f.flip()
	return out, next, err
}

// A discovery that read its selector before the protect tag changed must not write evidence
// computed with the old selector.
func TestDiscoverRejectsStaleSelector(t *testing.T) {
	e := jobstest.New(t, "")
	ctx := context.Background()
	const key = "mock/acct-1/thing"
	e.Mock.AddResource(jobstest.Scope, providers.Resource{Key: key, Kind: "resource", Tags: map[string]string{}})
	w := e.Worker(jobstest.Fast)
	w.Providers = providers.Registry{domain.ProviderMock: flipDuring{e.Mock, func() {
		if _, err := e.Pool.Exec(ctx, `UPDATE approved_provider_scopes SET protect_tag_value = 'other' WHERE scope_key = $1`, jobstest.Scope); err != nil {
			t.Error(err)
		}
	}}}
	if err := w.Discover(ctx); err == nil {
		t.Fatal("discovery with a stale selector: want error")
	}
	if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key = $1`, key); n != 0 {
		t.Fatalf("stale evidence written: %d rows", n)
	}
	w.Providers = providers.Registry{domain.ProviderMock: e.Mock}
	e.Rediscover(w)
	if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key = $1 AND observed_at > now() - interval '1 minute'`, key); n != 1 {
		t.Fatalf("rediscovery wrote %d rows", n)
	}
}
