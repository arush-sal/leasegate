package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// errLeaseLost: another dispatcher reclaimed the row after our lease expired.
var errLeaseLost = errors.New("jobs: outbox lease lost")

// Dispatcher delivers outbox rows. Rows are claimed with FOR UPDATE SKIP
// LOCKED under a lease; delivery and the DELIVERED mark commit together and
// only while the lease is still ours, so each row is delivered once even with
// several dispatchers or a crashed one (its lease expires and is reclaimed).
// Phase 1 sinks: portal (notification_deliveries) and the log.
type Dispatcher struct {
	Store       *postgres.Store
	Owner       string        // lease owner id; default random
	Lease       time.Duration // default 30s
	MaxAttempts int           // then FAILED; default 10
	Batch       int32         // default 50
	Backoff     func(attempt int) time.Duration
	Log         *slog.Logger
}

func (d *Dispatcher) defaults() {
	if d.Owner == "" {
		d.Owner = "dispatcher-" + uuid.NewString()
	}
	if d.Lease <= 0 {
		d.Lease = 30 * time.Second
	}
	if d.MaxAttempts <= 0 {
		d.MaxAttempts = 10
	}
	if d.Batch <= 0 {
		d.Batch = 50
	}
	if d.Backoff == nil {
		d.Backoff = ExpBackoff(time.Second, 5*time.Minute)
	}
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
}

// DispatchOnce claims one batch and delivers it; returns rows delivered.
func (d *Dispatcher) DispatchOnce(ctx context.Context) (int, error) {
	d.defaults()
	rows, err := db.New(d.Store.Pool).ClaimOutbox(ctx, db.ClaimOutboxParams{Owner: &d.Owner, LeaseSeconds: d.Lease.Seconds(), Max: d.Batch})
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, row := range rows {
		err := d.deliver(ctx, row)
		switch {
		case err == nil:
			n++
		case errors.Is(err, errLeaseLost):
		default:
			errs = append(errs, d.fail(ctx, row, err))
		}
	}
	return n, errors.Join(errs...)
}

func (d *Dispatcher) deliver(ctx context.Context, row db.Outbox) error {
	return d.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if id, err := uuid.Parse(row.Key); err == nil {
			recipients, err := q.OutboxRecipients(ctx, id)
			if err != nil {
				return err
			}
			for _, r := range recipients {
				if err := q.InsertDelivery(ctx, db.InsertDeliveryParams{OutboxID: row.ID, RecipientID: r, Template: row.Topic,
					Evidence: jsonb(map[string]any{"sink": "portal", "owner": d.Owner, "attempt": row.Attempts})}); err != nil {
					return err
				}
			}
		}
		n, err := q.MarkOutboxDelivered(ctx, db.MarkOutboxDeliveredParams{ID: row.ID, Owner: &d.Owner})
		if err != nil {
			return err
		}
		if n == 0 {
			return errLeaseLost
		}
		d.Log.Info("outbox delivered", "topic", row.Topic, "key", row.Key, "outbox_id", row.ID)
		return nil
	})
}

func (d *Dispatcher) fail(ctx context.Context, row db.Outbox, cause error) error {
	msg, class := cause.Error(), "TRANSIENT"
	giveUp := int(row.Attempts) >= d.MaxAttempts
	if giveUp {
		class = "PERMANENT"
	}
	_, err := db.New(d.Store.Pool).FailOutbox(ctx, db.FailOutboxParams{LastError: &msg, RetryClass: &class,
		BackoffSeconds: d.Backoff(int(row.Attempts)).Seconds(), GiveUp: giveUp, ID: row.ID, Owner: &d.Owner})
	d.Log.Warn("outbox delivery failed", "outbox_id", row.ID, "attempts", row.Attempts, "give_up", giveUp, "error", cause)
	return errors.Join(fmt.Errorf("outbox %s: %w", row.ID, cause), err)
}

// Run dispatches every poll until ctx ends; errors are logged, not fatal.
func (d *Dispatcher) Run(ctx context.Context, poll time.Duration) {
	d.defaults()
	if poll <= 0 {
		poll = time.Second
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		for {
			n, err := d.DispatchOnce(ctx)
			if err != nil && ctx.Err() == nil {
				d.Log.Error("outbox dispatch", "error", err)
			}
			if n == 0 || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
