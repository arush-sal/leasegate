//go:build integration

package riverit

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

func emit(t *testing.T, e *jobstest.Env, key string, n int) {
	t.Helper()
	for range n {
		if _, err := audit.Emit(ctx, e.Q, audit.Message{Topic: audit.TopicGrantStateChanged, Key: key, Payload: map[string]any{"k": key}}); err != nil {
			t.Fatal(err)
		}
	}
}

// Two dispatchers racing over the same rows deliver each row exactly once,
// to every portal recipient (requester and beneficiary, deduplicated).
func TestTwoDispatchersDeliverOnce(t *testing.T) {
	e := jobstest.New(t, "")
	g := e.Grant(e.ManageableEdge("outbox"), time.Hour)
	const rows = 40
	emit(t, e, g.ID.String(), rows)
	emit(t, e, "not-an-entity", 5) // log sink only
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &jobs.Dispatcher{Store: e.Store, Owner: fmt.Sprintf("d%d", i), Batch: 3}
			for {
				n, err := d.DispatchOnce(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				if n == 0 {
					return
				}
				mu.Lock()
				total += n
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if total != rows+5 {
		t.Fatalf("delivered %d, want %d", total, rows+5)
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE state <> 'DELIVERED'`); n != 0 {
		t.Fatalf("%d undelivered", n)
	}
	// Requester == beneficiary in the fixture: one portal row per message.
	if n := e.Count(`SELECT count(*) FROM notification_deliveries WHERE channel = 'portal' AND recipient_id = $1`, e.User); n != rows {
		t.Fatalf("%d portal deliveries, want %d", n, rows)
	}
}

// A dispatcher that claims and dies holds its rows only until the lease
// expires; another reclaims and delivers, and the dead one's late commit is refused.
func TestOutboxLeaseExpiryReclaim(t *testing.T) {
	e := jobstest.New(t, "")
	g := e.Grant(e.ManageableEdge("lease"), time.Hour)
	emit(t, e, g.ID.String(), 1)
	dead := "dead"
	claimed, err := e.Q.ClaimOutbox(ctx, db.ClaimOutboxParams{Owner: &dead, LeaseSeconds: 1, Max: 10})
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim %v %v", claimed, err)
	}
	live := &jobs.Dispatcher{Store: e.Store, Owner: "live"}
	if n, err := live.DispatchOnce(ctx); err != nil || n != 0 {
		t.Fatalf("leased row delivered early: %d %v", n, err)
	}
	time.Sleep(1100 * time.Millisecond)
	if n, err := live.DispatchOnce(ctx); err != nil || n != 1 {
		t.Fatalf("reclaim: %d %v", n, err)
	}
	if n, err := e.Q.MarkOutboxDelivered(ctx, db.MarkOutboxDeliveredParams{ID: claimed[0].ID, Owner: &dead}); err != nil || n != 0 {
		t.Fatalf("expired lease still committed: %d %v", n, err)
	}
	if s := e.Str(`SELECT attempts::text||':'||state FROM outbox`); s != "2:DELIVERED" {
		t.Fatalf("outbox %s", s)
	}
}

// A failing delivery backs off and, after MaxAttempts, is FAILED (not retried forever).
func TestOutboxFailureBackoff(t *testing.T) {
	e := jobstest.New(t, "")
	g := e.Grant(e.ManageableEdge("fail"), time.Hour)
	emit(t, e, g.ID.String(), 1)
	// The recipient lookup fails while the requests table is renamed away.
	if _, err := e.Pool.Exec(ctx, `ALTER TABLE requests RENAME TO requests_hidden`); err != nil {
		t.Fatal(err)
	}
	d := &jobs.Dispatcher{Store: e.Store, MaxAttempts: 2, Backoff: func(int) time.Duration { return 0 }}
	for range 2 {
		if _, err := d.DispatchOnce(ctx); err == nil {
			t.Fatal("want delivery error")
		}
	}
	if s := e.Str(`SELECT state||':'||attempts::text||':'||coalesce(retry_class,'') FROM outbox`); s != "FAILED:2:PERMANENT" {
		t.Fatalf("outbox %s", s)
	}
	if n, err := d.DispatchOnce(ctx); err != nil || n != 0 {
		t.Fatalf("failed row retried: %d %v", n, err)
	}
}
