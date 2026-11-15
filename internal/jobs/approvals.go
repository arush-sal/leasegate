package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// ApprovalSweepArgs is the periodic FLOW-002 approval sweep.
type ApprovalSweepArgs struct{}

// Kind is the River job kind.
func (ApprovalSweepArgs) Kind() string { return "approval_sweep" }

// InsertOpts sets priority 2 and uniqueness only while a tick is pending.
func (ApprovalSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 2, UniqueOpts: ReconcileArgs{}.InsertOpts().UniqueOpts}
}

// approvalSweepEvery is the sweep period; deadlines are honoured within it.
const approvalSweepEvery = time.Minute

const sweepBatch = 100

type requestView struct {
	Status  string `json:"status"`
	Version int32  `json:"version"`
}

// ApprovalSweep times out PENDING_APPROVAL requests past approval_expires_at
// (TIMED_OUT, system actor, audited, request.timed_out notification) and
// reminds approvers of the rest once per ApprovalReminderEvery (default 4h;
// request.approval_reminder). Both are version-checked conditional updates,
// so concurrent sweeps and racing approvals never double-act.
// ponytail: one batch per tick; a backlog over sweepBatch drains over several ticks.
func (w *Worker) ApprovalSweep(ctx context.Context) (timedOut, reminded int, err error) {
	now := w.now()
	late, err := w.q().PendingPastDeadline(ctx, db.PendingPastDeadlineParams{Now: now, Lim: sweepBatch})
	if err != nil {
		return 0, 0, err
	}
	var errs []error
	for _, r := range late {
		switch err := w.timeOut(ctx, r, now); {
		case err == nil:
			timedOut++
		case !errors.Is(err, domain.ErrConcurrentStateChanged) && !errors.Is(err, domain.ErrIllegalTransition):
			errs = append(errs, err)
		}
	}
	every := w.ApprovalReminderEvery
	if every <= 0 {
		every = 4 * time.Hour
	}
	due, err := w.q().PendingDueReminder(ctx, db.PendingDueReminderParams{Now: now, EverySeconds: every.Seconds(), Lim: sweepBatch})
	if err != nil {
		return timedOut, 0, errors.Join(append(errs, err)...)
	}
	for _, r := range due {
		err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
			n, err := q.MarkReminded(ctx, db.MarkRemindedParams{Now: now, ID: r.ID, Version: r.Version, EverySeconds: every.Seconds()})
			if err != nil || n == 0 {
				return err
			}
			reminded++
			_, err = audit.Emit(ctx, q, audit.Message{Topic: audit.TopicApprovalReminder, Key: r.ID.String(),
				Payload: map[string]any{"request_id": r.ID, "status": r.Status, "required_approvers": r.RequiredApprovers,
					"approval_expires_at": r.ApprovalExpiresAt}})
			return err
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return timedOut, reminded, errors.Join(errs...)
}

func (w *Worker) timeOut(ctx context.Context, r db.Request, now time.Time) error {
	return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		cur, err := q.GetRequestForUpdate(ctx, r.ID)
		if err != nil {
			return err
		}
		reason := "approval deadline passed"
		upd, err := postgres.TransitionRequest(ctx, q, r.ID, r.Version, domain.EventTimeout, domain.ActorSystem,
			postgres.RequestPatch{StatusReason: &reason})
		if err != nil {
			return err
		}
		if _, err := audit.Append(ctx, q, audit.Event{EntityType: "request", EntityID: r.ID, Action: "request.timed_out",
			ActorKind: domain.ActorSystem, Origin: audit.OriginWorker, Before: requestView{cur.Status, cur.Version},
			After: requestView{upd.Status, upd.Version}, Reason: reason, OccurredAt: now}); err != nil {
			return err
		}
		_, err = audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRequestTimedOut, Key: r.ID.String(),
			Payload: map[string]any{"request_id": r.ID, "status": upd.Status, "reason": reason}})
		return err
	})
}
