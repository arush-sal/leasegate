//go:build integration

package jobs_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
)

// pending inserts a PENDING_APPROVAL request created at created with deadline.
func pending(e *jobstest.Env, created, deadline time.Time) uuid.UUID {
	e.T.Helper()
	var id uuid.UUID
	if err := e.Pool.QueryRow(context.Background(), `INSERT INTO requests (requester_id, beneficiary_id, source_channel, provider, edge_key,
		entitlement, scope_hash, duration_seconds, reason, status, required_approvers, created_at, approval_expires_at)
		VALUES ($1, $1, 'web', 'mock', 'mock/x/edge/'||gen_random_uuid(), '{}', 'h', 3600, 'r', 'PENDING_APPROVAL', '{group:a}', $2, $3)
		RETURNING id`, e.User, created, deadline).Scan(&id); err != nil {
		e.T.Fatal(err)
	}
	return id
}

// FLOW-002: a PENDING_APPROVAL request past its deadline becomes TIMED_OUT
// with audit and a notification; approvers are reminded once per interval.
func TestApprovalSweep(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	now := time.Now().UTC()
	w := e.Worker(jobstest.Fast)
	w.Now = func() time.Time { return now }
	w.ApprovalReminderEvery = 4 * time.Hour

	late := pending(e, now.Add(-25*time.Hour), now.Add(-time.Hour))
	due := pending(e, now.Add(-5*time.Hour), now.Add(19*time.Hour))
	fresh := pending(e, now.Add(-time.Hour), now.Add(23*time.Hour))

	timedOut, reminded, err := w.ApprovalSweep(ctx)
	if err != nil || timedOut != 1 || reminded != 1 {
		t.Fatalf("sweep = %d timed out, %d reminded, %v", timedOut, reminded, err)
	}
	if s := e.Str(`SELECT status||':'||version FROM requests WHERE id = $1`, late); s != "TIMED_OUT:2" {
		t.Fatalf("late request %s", s)
	}
	if n := e.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'request.timed_out' AND actor_kind = 'system'`, late); n != 1 {
		t.Fatal("timeout not audited")
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE key = $1 AND topic = 'request.timed_out'`, late.String()); n != 1 {
		t.Fatal("timeout not notified")
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE key = $1 AND topic = 'request.approval_reminder'`, due.String()); n != 1 {
		t.Fatal("due request not reminded")
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE key = $1`, fresh.String()); n != 0 {
		t.Fatal("fresh request reminded")
	}
	e.VerifyChain("request", late)

	// Idempotent: a second sweep in the same interval does nothing.
	if timedOut, reminded, err := w.ApprovalSweep(ctx); err != nil || timedOut+reminded != 0 {
		t.Fatalf("second sweep = %d, %d, %v", timedOut, reminded, err)
	}
	// One interval later the still-pending request is reminded again.
	now = now.Add(4 * time.Hour)
	if _, reminded, err := w.ApprovalSweep(ctx); err != nil || reminded != 2 {
		t.Fatalf("next interval reminded %d, %v", reminded, err)
	}
}
