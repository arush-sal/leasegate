package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

// SpikeReconcileArgs is the periodic tick. Unique only while a previous tick is
// still queued/running (default states would include completed and block
// every later tick).
type SpikeReconcileArgs struct{}

// Kind returns the River job kind.
func (SpikeReconcileArgs) Kind() string { return "reconcile_expired" }

// InsertOpts sets priority 1, three attempts and uniqueness while a tick is pending.
func (SpikeReconcileArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 1, MaxAttempts: 3, UniqueOpts: river.UniqueOpts{
		ByArgs: true,
		ByState: []rivertype.JobState{rivertype.JobStateAvailable, rivertype.JobStatePending,
			rivertype.JobStateRunning, rivertype.JobStateScheduled, rivertype.JobStateRetryable},
	}}
}

// ReconcileWorker runs Reconcile on each periodic tick.
type ReconcileWorker struct {
	river.WorkerDefaults[SpikeReconcileArgs]
	DB    *pgxpool.Pool
	Grace time.Duration
}

// Work reconciles expired grants.
func (w *ReconcileWorker) Work(ctx context.Context, _ *river.Job[SpikeReconcileArgs]) error {
	_, _, err := Reconcile(ctx, w.DB, river.ClientFromContext[pgx.Tx](ctx), w.Grace)
	return err
}

// MarkOverdue flags grants past expires_at+grace as REVOKE_OVERDUE. Pure SQL,
// independent of River: works with the queue stalled or every worker down.
func MarkOverdue(ctx context.Context, db *pgxpool.Pool, grace time.Duration) ([]string, error) {
	rows, err := db.Query(ctx, `UPDATE spike_grants SET state=$2, overdue_at=now()
		WHERE state IN ('ACTIVE','EXPIRED') AND expires_at + make_interval(secs => $1) < now() RETURNING id`,
		grace.Seconds(), StateOverdue)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// RunOverdueDetector is the River-independent loop that keeps flagging overdue
// grants. Failures are reported via onError (never swallowed) and the loop keeps
// ticking; it returns an error only for an invalid interval.
func RunOverdueDetector(ctx context.Context, db *pgxpool.Pool, grace, every time.Duration, onOverdue func([]string), onError func(error)) error {
	if every <= 0 {
		return errors.New("jobs: overdue detector interval must be > 0")
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		ids, err := MarkOverdue(ctx, db, grace)
		switch {
		case err != nil && ctx.Err() == nil && onError != nil:
			onError(err)
		case err == nil && len(ids) > 0 && onOverdue != nil:
			onOverdue(ids)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// EnqueueExpired moves ACTIVE-and-expired grants to EXPIRED and enqueues one
// priority-1 revoke job per unrevoked expired/overdue grant, in one tx. Unique
// args make it safe to run repeatedly and from several nodes. Grants whose revoke
// failed permanently, was guard-denied or was discarded are not re-enqueued every tick: they stay
// REVOKE_OVERDUE (detector/alert) until an operator acts. Returns new jobs only.
func EnqueueExpired(ctx context.Context, db *pgxpool.Pool, c *river.Client[pgx.Tx]) (int, error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	rows, err := tx.Query(ctx, `SELECT id FROM spike_grants
		WHERE state IN ('ACTIVE','EXPIRED','REVOKE_OVERDUE') AND expires_at <= now()
		  AND (reason IS NULL OR reason NOT IN ('REVOKE_PERMANENT_FAILURE','REVOKE_GUARD_DENIED'))
		  AND NOT EXISTS (SELECT 1 FROM river_job j WHERE j.kind='revoke_grant'
		      AND j.state='discarded' AND j.args->>'grant_id'=spike_grants.id)
		ORDER BY expires_at FOR UPDATE SKIP LOCKED`)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	enq := 0
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `UPDATE spike_grants SET state='EXPIRED' WHERE id=$1 AND state='ACTIVE'`, id); err != nil {
			return 0, err
		}
		r, err := c.InsertTx(ctx, tx, SpikeRevokeArgs{GrantID: id, Op: "revoke"}, nil)
		if err != nil {
			return 0, err
		}
		if !r.UniqueSkippedAsDuplicate {
			enq++
		}
	}
	return enq, tx.Commit(ctx)
}

// Reconcile = detector first (never blocked by queue health), then enqueue.
func Reconcile(ctx context.Context, db *pgxpool.Pool, c *river.Client[pgx.Tx], grace time.Duration) (overdue []string, enqueued int, err error) {
	overdue, derr := MarkOverdue(ctx, db, grace)
	enqueued, eerr := EnqueueExpired(ctx, db, c) // still enqueue if the detector failed
	return overdue, enqueued, errors.Join(derr, eerr)
}
