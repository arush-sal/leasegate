package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// ReconcileResult counts what one reconcile pass did.
type ReconcileResult struct {
	Overdue, AtRisk                    []uuid.UUID
	Expired, Revokes, Recovered, Drift int
	InvitesExpired, DeadLettersSaved   int64
}

// holdReasons mark grants that need a human: reconcile never re-enqueues
// their revocation (ADR-0004 item 2); an operator retry does.
var holdReasons = []string{string(domain.ReasonRevokePermanentFailure), string(domain.ReasonRevokeGuardDenied),
	string(domain.ReasonAmbiguousOwnership), string(domain.ReasonEvidenceStale)}

// HoldReason reports whether reason holds a revocation for an operator
// (reconcile never re-enqueues it; an admin retry clears it).
func HoldReason(reason string) bool { return slices.Contains(holdReasons, reason) }

// heldReasons are holdReasons plus VERIFY_TIMEOUT: stale-operation recovery
// leaves all of them to an operator.
var heldReasons = append([]string{string(domain.ReasonVerifyTimeout)}, holdReasons...)

// atRiskReasons hold a grant before ACTIVE where a write may have landed with
// no expiry clock running; the detector alerts on them.
var atRiskReasons = []string{string(domain.ReasonVerifyTimeout), string(domain.ReasonAmbiguousOwnership)}

// revokeCandidatesSQL: unrevoked expired/overdue grants not on hold and with
// no discarded revoke job. river_job is outside the sqlc schema.
const revokeCandidatesSQL = `SELECT g.id FROM grants g
WHERE g.state IN ('EXPIRED', 'REVOKE_OVERDUE') AND coalesce(g.reason_code, '') <> ALL($1::text[])
  AND NOT EXISTS (SELECT 1 FROM river_job j WHERE j.kind = 'revoke_grant' AND j.state = 'discarded'
                  AND j.args->>'grant_id' = g.id::text)
ORDER BY g.expires_at`

// revokeJobsSQL: whether a grant has a revoke_grant job queued or running, and
// whether one was discarded. river_job is outside the sqlc schema.
// ponytail: scans river_job by args like revokeCandidatesSQL; index args->>'grant_id' if the table grows.
const revokeJobsSQL = `SELECT
  coalesce(bool_or(state IN ('available', 'pending', 'running', 'retryable', 'scheduled')), false),
  coalesce(bool_or(state = 'discarded'), false)
FROM river_job WHERE kind = 'revoke_grant' AND args->>'grant_id' = $1::text`

// RevokeJobs reports whether grantID has a revoke job queued or running
// (live) and whether one was discarded (River gave up; reconcile never
// re-enqueues the grant).
func RevokeJobs(ctx context.Context, q db.DBTX, grantID uuid.UUID) (live, discarded bool, err error) {
	err = q.QueryRow(ctx, revokeJobsSQL, grantID).Scan(&live, &discarded)
	return live, discarded, err
}

// RevokeHeld reports whether g's revocation waits for an operator: on the
// revoke side (EXPIRED, REVOKING, VERIFY_REVOKE, REVOKE_OVERDUE) with a hold
// reason, or with a discarded revoke job and none live. live reports a revoke
// job queued or running for g (an admin retry is then a no-op).
func RevokeHeld(ctx context.Context, q db.DBTX, g db.Grant) (held, live bool, err error) {
	switch domain.GrantState(g.State) {
	case domain.GrantExpired, domain.GrantRevoking, domain.GrantVerifyRevoke, domain.GrantRevokeOverdue:
	default:
		return false, false, nil
	}
	live, discarded, err := RevokeJobs(ctx, q, g.ID)
	if err != nil {
		return false, false, err
	}
	held = (g.ReasonCode != nil && slices.Contains(holdReasons, *g.ReasonCode)) || (discarded && !live)
	return held, live, nil
}

// archiveDiscardedSQL copies discarded River jobs into job_dead_letters
// before River's cleaner deletes them (ADR-0004 item 6).
const archiveDiscardedSQL = `INSERT INTO job_dead_letters (river_job_id, kind, args, errors, finalized_at)
SELECT id, kind, args, coalesce(to_jsonb(errors), '[]'::jsonb), finalized_at FROM river_job WHERE state = 'discarded'
ON CONFLICT (river_job_id) DO NOTHING`

// Reconcile runs one pass in spec 8.3 order: overdue detector, expired owned
// grants, in-flight operations, pending invites, the dead-letter sweep, then
// the read-only provider drift scan.
// Every step runs even if an earlier one failed; errors are joined.
func (w *Worker) Reconcile(ctx context.Context, c *river.Client[pgx.Tx]) (ReconcileResult, error) {
	var r ReconcileResult
	var errs []error
	var err error
	r.Overdue, err = w.MarkOverdue(ctx)
	errs = append(errs, err)
	r.AtRisk, err = w.AlertAtRisk(ctx)
	errs = append(errs, err)
	r.Expired, r.Revokes, err = w.enqueueExpired(ctx, c)
	errs = append(errs, err)
	r.Recovered, err = w.recoverStale(ctx, c)
	errs = append(errs, err)
	r.InvitesExpired, err = w.expireInvites(ctx, c)
	errs = append(errs, err)
	r.DeadLettersSaved, err = w.ArchiveDiscarded(ctx)
	errs = append(errs, err)
	r.Drift, err = w.ProviderDrift(ctx)
	errs = append(errs, err)
	return r, errors.Join(errs...)
}

// MarkOverdue flags watched grants past expires_at + Grace as REVOKE_OVERDUE
// with an alert. Pure SQL plus audit: it needs no River client or leader, so
// it keeps working with the queue stalled (spec 6.2).
func (w *Worker) MarkOverdue(ctx context.Context) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		rows, err := q.OverdueGrants(ctx, w.Grace.Seconds())
		if err != nil {
			return err
		}
		now := w.now()
		for _, row := range rows {
			if _, err := w.move(ctx, q, row.ID, row.Version, domain.EventOverdue, domain.ActorSystem, audit.OriginDetector,
				postgres.GrantPatch{OverdueAt: &now}, nil); err != nil {
				return err
			}
			if _, err := audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRevokeOverdue, Key: row.ID.String(),
				Payload: map[string]any{"grant_id": row.ID, "grace_seconds": w.Grace.Seconds()}}); err != nil {
				return err
			}
			ids = append(ids, row.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		w.log().Error("revocation overdue", "grant_id", id)
	}
	return ids, nil
}

// AlertAtRisk emits a grant.at_risk alert, once per hold, for every grant
// held before ACTIVE with an at-risk reason (VERIFY_TIMEOUT,
// AMBIGUOUS_OWNERSHIP): access may exist that no expiry will revoke. Pure SQL
// plus outbox, like MarkOverdue.
func (w *Worker) AlertAtRisk(ctx context.Context) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		ids = nil
		rows, err := q.AtRiskGrants(ctx, db.AtRiskGrantsParams{Reasons: atRiskReasons, Topic: audit.TopicGrantAtRisk})
		if err != nil {
			return err
		}
		for _, row := range rows {
			if _, err := audit.Emit(ctx, q, audit.Message{Topic: audit.TopicGrantAtRisk, Key: row.ID.String(),
				Payload: map[string]any{"grant_id": row.ID, "state": row.State, "reason": row.ReasonCode}}); err != nil {
				return err
			}
			ids = append(ids, row.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		w.log().Error("grant held before activation; access may exist", "grant_id", id)
	}
	return ids, nil
}

// RunOverdueDetector is the River-independent loop around MarkOverdue and
// AlertAtRisk; onOverdue gets both. Failures go to onError (never swallowed)
// and the loop keeps ticking; it returns an error only for an invalid
// interval.
func (w *Worker) RunOverdueDetector(ctx context.Context, every time.Duration, onOverdue func([]uuid.UUID), onError func(error)) error {
	if every <= 0 {
		return errors.New("jobs: overdue detector interval must be > 0")
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		ids, err := w.MarkOverdue(ctx)
		risk, rerr := w.AlertAtRisk(ctx)
		ids, err = append(ids, risk...), errors.Join(err, rerr)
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

// enqueueExpired moves ACTIVE grants past expires_at to EXPIRED and enqueues
// priority-1 revoke jobs for every unrevoked expired/overdue grant not on
// hold, in one tx. Unique args make repeats and multiple nodes safe.
func (w *Worker) enqueueExpired(ctx context.Context, c *river.Client[pgx.Tx]) (expired, enqueued int, err error) {
	err = w.Store.InTx(ctx, func(ctx context.Context, tx pgx.Tx, q *db.Queries) error {
		expired, enqueued = 0, 0
		rows, err := q.ExpiredActiveGrants(ctx)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if _, err := w.move(ctx, q, row.ID, row.Version, domain.EventExpire, domain.ActorSystem, audit.OriginReconciler,
				postgres.GrantPatch{Reason: reasonPtr(domain.ReasonExpired)}, nil); err != nil {
				return err
			}
			expired++
		}
		cand, err := tx.Query(ctx, revokeCandidatesSQL, holdReasons)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(cand, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		for _, id := range ids {
			res, err := c.InsertTx(ctx, tx, RevokeArgs{GrantID: id, Op: RevokeExpire}, nil)
			if err != nil {
				return err
			}
			if !res.UniqueSkippedAsDuplicate {
				enqueued++
			}
		}
		return nil
	})
	return expired, enqueued, err
}

// recoverStale enqueues a readback-first recovery for every INTENT/SENT
// operation untouched for longer than JobTimeout (crash between provider call
// and DB write, spec 8.2 invariant 7). Held grants are left to an operator.
func (w *Worker) recoverStale(ctx context.Context, c *river.Client[pgx.Tx]) (int, error) {
	age := w.JobTimeout
	if age <= 0 {
		age = time.Minute
	}
	ids, err := w.q().StaleOperations(ctx, db.StaleOperationsParams{OlderSeconds: age.Seconds(), HeldReasons: heldReasons})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		res, err := c.Insert(ctx, RecoverOperationArgs{OperationID: id}, nil)
		if err != nil {
			return n, err
		}
		if !res.UniqueSkippedAsDuplicate {
			n++
		}
	}
	return n, nil
}

// expireInvites rolls back grants whose invitation deadline passed unaccepted
// (T-13/T-14 shape): the grant was never ACTIVE.
func (w *Worker) expireInvites(ctx context.Context, c *river.Client[pgx.Tx]) (int64, error) {
	var n int64
	err := w.Store.InTx(ctx, func(ctx context.Context, tx pgx.Tx, q *db.Queries) error {
		rows, err := q.ExpiredInviteGrants(ctx)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err := q.ExpireInvites(ctx, row.ID); err != nil {
				return err
			}
			if _, err := w.move(ctx, q, row.ID, row.Version, domain.EventRollback, domain.ActorWorker, audit.OriginReconciler,
				postgres.GrantPatch{Reason: reasonPtr(domain.ReasonExpired)}, nil); err != nil {
				return err
			}
			if _, err := c.InsertTx(ctx, tx, RevokeArgs{GrantID: row.ID, Op: RevokeRollback}, nil); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// ArchiveDiscarded copies every discarded River job into job_dead_letters
// (idempotent); returns the rows newly archived.
func (w *Worker) ArchiveDiscarded(ctx context.Context) (int64, error) {
	tag, err := w.Store.Pool.Exec(ctx, archiveDiscardedSQL)
	return tag.RowsAffected(), err
}

// SweepIdempotencyKeys is the janitor tick: expired idempotency keys never
// replay (the API filters them), this deletes them.
func (w *Worker) SweepIdempotencyKeys(ctx context.Context) (int64, error) {
	return w.q().SweepExpiredIdempotencyKeys(ctx, w.now())
}

// DriftScopeNotInspected is the drift kind (edge_key = scope key) of an
// approved scope the scan could not read because its adapter is not enabled.
const DriftScopeNotInspected = "SCOPE_NOT_INSPECTED"

// ProviderDrift records each provider's read-only Reconcile findings (spec
// 9.5: broker-owned objects changed out of band) as OPEN drift events for
// manual review, once per (edge, kind) while one is open. It never writes to
// a provider and never restores or deletes anything. An approved scope with
// no enabled adapter is never silently skipped: it is a DriftScopeNotInspected
// event and counts in leasegate_reconcile_scopes_skipped. Scopes fail
// independently; it returns the number of new events.
func (w *Worker) ProviderDrift(ctx context.Context) (int, error) {
	scopes, err := w.q().ApprovedScopes(ctx)
	if err != nil {
		return 0, err
	}
	n, skipped := 0, 0
	var errs []error
	for _, s := range scopes {
		p := w.Providers[domain.ProviderKind(s.Provider)]
		var diffs []providers.Difference
		var err error // scope-local: a previous scope's failure must not leak into this one
		if p == nil {
			skipped++
			w.log().Error("approved scope not inspected: provider adapter not enabled", "provider", s.Provider, "scope", s.ScopeKey)
			diffs = []providers.Difference{{EdgeKey: s.ScopeKey, Kind: DriftScopeNotInspected,
				Observed: providers.ObservedState{Attributes: map[string]string{"reason": "provider adapter not enabled"}}}}
		} else {
			diffs, err = p.Reconcile(ctx, providers.Scope{Provider: domain.ProviderKind(s.Provider), ScopeKey: s.ScopeKey})
		}
		if err == nil && p != nil && s.Provider == string(domain.ProviderEKS) {
			var more []providers.Difference
			more, err = w.eksDrift(ctx, p, s.ScopeKey)
			diffs = append(diffs, more...)
		}
		if err == nil && p != nil && s.Provider == string(domain.ProviderGitHub) {
			var more []providers.Difference
			more, err = w.githubDrift(ctx, p, s.ScopeKey)
			diffs = append(diffs, more...)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("reconcile %s/%s: %w", s.Provider, s.ScopeKey, err))
			continue
		}
		err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
			for _, d := range diffs {
				open, err := q.OpenDriftExists(ctx, db.OpenDriftExistsParams{Provider: s.Provider, EdgeKey: d.EdgeKey, Kind: d.Kind})
				if err != nil || open {
					if err != nil {
						return err
					}
					continue
				}
				if err := q.InsertDriftEvent(ctx, db.InsertDriftEventParams{Provider: s.Provider, EdgeKey: d.EdgeKey, Kind: d.Kind,
					Expected: jsonb(d.Expected.Attributes), Observed: jsonb(d.Observed.Attributes)}); err != nil {
					return err
				}
				n++
				w.log().Error("provider drift; manual review required", "provider", s.Provider, "key", d.EdgeKey, "kind", d.Kind)
			}
			return nil
		})
		errs = append(errs, err)
	}
	if w.Metrics != nil {
		w.Metrics.ReconcileScopesSkipped.Set(float64(skipped))
	}
	return n, errors.Join(errs...)
}
