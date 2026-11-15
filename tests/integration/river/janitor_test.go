//go:build integration

package riverit

import (
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
)

// The worker's periodic janitor sweeps expired idempotency keys (and only
// those) without any API traffic.
func TestJanitorSweepsExpiredIdempotencyKeys(t *testing.T) {
	e := jobstest.New(t, "")
	for key, expires := range map[string]string{"old": "now() - interval '1 second'", "live": "now() + interval '1 hour'"} {
		if _, err := e.Pool.Exec(ctx, `INSERT INTO idempotency_keys (actor_id, idempotency_key, operation_type, request_hash, expires_at)
			VALUES ($1, $2, 'request.create', 'sha256:x', `+expires+`)`, e.User, key); err != nil {
			t.Fatal(err)
		}
	}
	o := jobstest.Fast
	o.ReconcileEvery = time.Hour // periodic jobs on; RunOnStart fires the first tick
	jobstest.Start(t, e.Worker(o))
	jobstest.Eventually(t, 20*time.Second, "expired key swept", func() bool {
		return e.Count(`SELECT count(*) FROM idempotency_keys WHERE idempotency_key = 'old'`) == 0
	})
	if n := e.Count(`SELECT count(*) FROM idempotency_keys WHERE idempotency_key = 'live'`); n != 1 {
		t.Fatal("live key swept")
	}
}
