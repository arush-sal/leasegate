// Package jobs is the Phase 0 spike of LeaseGate durable jobs on River OSS
// (MPL-2.0) + PostgreSQL. It fills the OSS gaps (durable periodic trigger,
// overdue detection, dead-letter surfacing) with plain SQL. Spike code only:
// the spike_* tables are not the production schema.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/providers"
)

// Grant states used by the spike (subset of spec 8.2).
const (
	StateActive  = "ACTIVE"
	StateExpired = "EXPIRED"
	StateRevoked = "REVOKED"
	StateOverdue = "REVOKE_OVERDUE"
	// StateBlocked is for pre-activation provisioning only; a revoke failure
	// never uses it (it would hide the grant from the overdue detector).
	StateBlocked = "BLOCKED"
)

// ReasonRevokePermanent is the reason code (spec 8.2: reason codes, not states)
// recorded on a grant whose revoke failed permanently and needs a human.
const ReasonRevokePermanent = "REVOKE_PERMANENT_FAILURE"

// ReasonRevokeGuardDenied is recorded when guard.AuthorizeOwnedRevocation
// refuses the revoke (Terraform-protected, unknown/stale evidence, or not a
// proven broker-owned removable edge). No provider call was made.
const ReasonRevokeGuardDenied = "REVOKE_GUARD_DENIED"

// SchemaSQL is the spike domain schema, applied after River's own migrations.
const SchemaSQL = `
CREATE TABLE IF NOT EXISTS spike_grants (
  id         text PRIMARY KEY,
  state      text NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  overdue_at timestamptz,
  reason     text,
  edge_key      text,
  resource_keys text[]
);
CREATE INDEX IF NOT EXISTS spike_grants_expires_state ON spike_grants (expires_at, state);
CREATE TABLE IF NOT EXISTS spike_outbox (
  id         bigserial PRIMARY KEY,
  grant_id   text NOT NULL,
  event      text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS spike_provider_calls (
  id       bigserial PRIMARY KEY,
  grant_id text NOT NULL,
  kind     text NOT NULL,
  at       timestamptz NOT NULL DEFAULT clock_timestamp()
);`

// ErrPermanent marks non-retryable failures (auth denied, protected resource,
// missing prerequisite, policy error): spec 8.3 "retry only transient".
var ErrPermanent = providers.ErrPermanent

// ErrStillPresent is returned (retryable) when the provider reported a
// successful revoke but readback still shows the edge (T-26).
var ErrStillPresent = errors.New("jobs: readback still shows the edge after revoke")

// Provider is the (fake in the spike) provider revoke of one edge. Revoke must
// be idempotent: River is at-least-once, never exactly-once (spec 6.2, T-25).
// VerifyRevoke is the readback (spec 9.1); absent=true only when the edge is
// proven gone.
type Provider interface {
	Revoke(ctx context.Context, edgeKey string) error
	VerifyRevoke(ctx context.Context, edgeKey string) (absent bool, err error)
}

// SpikeRevokeArgs is the revoke_grant job payload: unique by (grant_id, op) so duplicate events dedupe. Priority 1
// is River's highest. Default unique states include completed, so a duplicate
// event after success is still skipped (until River's cleaner removes the row).
type SpikeRevokeArgs struct {
	GrantID string `json:"grant_id" river:"unique"`
	Op      string `json:"op" river:"unique"`
}

// Kind returns the River job kind.
func (SpikeRevokeArgs) Kind() string { return "revoke_grant" }

// InsertOpts sets priority 1, five attempts and uniqueness by args.
func (SpikeRevokeArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 1, MaxAttempts: 5, UniqueOpts: river.UniqueOpts{ByArgs: true}}
}

// ExpBackoff returns base*2^(attempt-1) capped at maxD (the maximum), with +-20% jitter.
func ExpBackoff(base, maxD time.Duration) func(attempt int) time.Duration {
	return func(attempt int) time.Duration {
		d := maxD
		if attempt >= 1 && attempt < 40 {
			if x := base << (attempt - 1); x > 0 && x < maxD {
				d = x
			}
		}
		return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // G404: non-security backoff jitter
	}
}

// RevokeWorker revokes a grant at the provider and records the resulting state.
type RevokeWorker struct {
	river.WorkerDefaults[SpikeRevokeArgs]
	DB       *pgxpool.Pool
	Provider Provider
	Guard    *guard.Guard // nil denies every revoke (fail closed)
	Backoff  func(attempt int) time.Duration
}

// NextRetry schedules the next attempt using the configured backoff.
func (w *RevokeWorker) NextRetry(j *river.Job[SpikeRevokeArgs]) time.Time {
	return time.Now().Add(w.Backoff(j.Attempt))
}

// Work revokes the grant's edge: guard first (T-24, no provider call on deny),
// then provider Revoke, then readback; REVOKED only when readback proves the
// edge absent (CORE-005, T-26). Guard denials and permanent errors record a
// reason code and cancel the job.
func (w *RevokeWorker) Work(ctx context.Context, j *river.Job[SpikeRevokeArgs]) error {
	id := j.Args.GrantID
	var edge string
	var res []string
	if err := w.DB.QueryRow(ctx, `SELECT coalesce(edge_key,''), coalesce(resource_keys,'{}') FROM spike_grants WHERE id=$1`, id).Scan(&edge, &res); err != nil {
		return err
	}
	if err := w.Guard.AuthorizeOwnedRevocation(ctx, res, edge); err != nil {
		return w.hold(ctx, id, ReasonRevokeGuardDenied, err)
	}
	if err := w.Provider.Revoke(ctx, edge); err != nil {
		if errors.Is(err, ErrPermanent) {
			return w.hold(ctx, id, ReasonRevokePermanent, err)
		}
		return err // transient: River retries via NextRetry, discards after MaxAttempts
	}
	absent, err := w.Provider.VerifyRevoke(ctx, edge)
	switch {
	case err != nil:
		return err // readback failed: retry, not REVOKED
	case !absent:
		return fmt.Errorf("%w: %q", ErrStillPresent, edge)
	}
	_, err = w.DB.Exec(ctx, `UPDATE spike_grants SET state=$2, revoked_at=now() WHERE id=$1`, id, StateRevoked)
	return err
}

// hold records reason and cancels the job: it needs a human, not an endless
// retry loop. State is left alone (ACTIVE/EXPIRED/REVOKE_OVERDUE) so the
// overdue detector keeps seeing the grant.
func (w *RevokeWorker) hold(ctx context.Context, id, reason string, cause error) error {
	if _, err := w.DB.Exec(ctx, `UPDATE spike_grants SET reason=$2 WHERE id=$1 AND state<>'REVOKED'`, id, reason); err != nil {
		return err
	}
	return river.JobCancel(cause)
}

// DeadLetterHook is a river.ErrorHandler that fires OnDeadLetter when the
// failing attempt is the last one (the job moves to `discarded`).
type DeadLetterHook struct {
	OnDeadLetter func(*rivertype.JobRow, error)
}

// HandleError calls OnDeadLetter when the failed attempt was the last one.
func (h DeadLetterHook) HandleError(_ context.Context, j *rivertype.JobRow, err error) *river.ErrorHandlerResult {
	if j.Attempt >= j.MaxAttempts && h.OnDeadLetter != nil {
		h.OnDeadLetter(j, err)
	}
	return nil
}

// HandlePanic treats a panic as an ordinary error for dead-letter purposes.
func (h DeadLetterHook) HandlePanic(ctx context.Context, j *rivertype.JobRow, _ any, _ string) *river.ErrorHandlerResult {
	return h.HandleError(ctx, j, errors.New("panic"))
}

// DeadLettered counts grants with a discarded (retries exhausted) job: metric
// jobs_deadlettered. Pure SQL on river_job, so it also sees jobs the rescuer
// discards (which never reach DeadLetterHook). River OSS has no DLQ.
func DeadLettered(ctx context.Context, db *pgxpool.Pool) (n int, err error) {
	err = db.QueryRow(ctx, `SELECT count(DISTINCT args->>'grant_id') FROM river_job WHERE kind='revoke_grant' AND state='discarded'`).Scan(&n)
	return
}

// Options configures NewClient.
type Options struct {
	Provider       Provider
	Guard          *guard.Guard                    // nil denies every revoke (fail closed)
	Backoff        func(attempt int) time.Duration // default ExpBackoff(5s, 10m)
	ReconcileEvery time.Duration                   // 0 = no periodic reconciler
	Grace          time.Duration                   // overdue = expires_at + Grace
	JobTimeout     time.Duration                   // 0 = river default (1m); -1 = none
	RescueAfter    time.Duration                   // 0 = river default (1h)
	OnDeadLetter   func(*rivertype.JobRow, error)
	InsertOnly     bool // no queues/workers: enqueue only
	MaxWorkers     int  // default 10
}

// NewClient builds a River client with the revoke and reconcile workers registered.
func NewClient(db *pgxpool.Pool, o Options) (*river.Client[pgx.Tx], error) {
	if o.Backoff == nil {
		o.Backoff = ExpBackoff(5*time.Second, 10*time.Minute)
	}
	if o.MaxWorkers == 0 {
		o.MaxWorkers = 10
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &RevokeWorker{DB: db, Provider: o.Provider, Guard: o.Guard, Backoff: o.Backoff})
	river.AddWorker(workers, &ReconcileWorker{DB: db, Grace: o.Grace})
	cfg := &river.Config{
		Workers:              workers,
		JobTimeout:           o.JobTimeout,
		RescueStuckJobsAfter: o.RescueAfter,
		FetchPollInterval:    100 * time.Millisecond,
		ErrorHandler:         DeadLetterHook{OnDeadLetter: o.OnDeadLetter},
	}
	if !o.InsertOnly {
		cfg.Queues = map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: o.MaxWorkers}}
	}
	if o.ReconcileEvery > 0 {
		// In-memory, leader-elected, NOT durable: lost ticks are not replayed.
		// RunOnStart + Startup() cover restarts; the SQL detector covers stalls.
		cfg.PeriodicJobs = []*river.PeriodicJob{river.NewPeriodicJob(
			river.PeriodicInterval(o.ReconcileEvery),
			func() (river.JobArgs, *river.InsertOpts) { return SpikeReconcileArgs{}, nil },
			&river.PeriodicJobOpts{RunOnStart: true},
		)}
	}
	return river.NewClient(riverpgxv5.New(db), cfg)
}
