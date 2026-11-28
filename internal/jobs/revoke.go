package jobs

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// revokeReason is the reason recorded when the worker itself moves an
// ACTIVE/EXPIRED grant to REVOKING; nil keeps the stored one (EXPIRED).
var revokeReason = map[string]*domain.ReasonCode{
	RevokeSurrender:   reasonPtr(domain.ReasonSurrendered),
	RevokeAdminRevoke: reasonPtr(domain.ReasonAdminRevoked),
	RevokeRollback:    reasonPtr(domain.ReasonRequesterCancelled),
}

// Revoke drives a grant to REVOKED (its broker-owned edge proven absent) or
// RELEASED (other grants still hold the shared edge). It never calls OPA: the
// owned path is guard.AuthorizeOwnedRevocation only (T-24). op is a Revoke*
// constant; "" only resumes a revocation already in progress.
func (w *Worker) Revoke(ctx context.Context, id uuid.UUID, op string) error {
	for range maxSteps {
		g, err := w.q().GetGrant(ctx, id)
		if err != nil {
			return missing(err)
		}
		switch s := domain.GrantState(g.State); {
		case op == "":
			if s != domain.GrantRevoking && s != domain.GrantRevokeOverdue && s != domain.GrantVerifyRevoke {
				return nil
			}
		case s == domain.GrantActive || s == domain.GrantExpired:
			err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
				_, err := w.move(ctx, q, g.ID, g.Version, domain.EventRevoke, domain.ActorWorker, audit.OriginWorker,
					postgres.GrantPatch{Reason: revokeReason[op]}, nil)
				return err
			})
			if err != nil {
				return err
			}
			continue
		case (s == domain.GrantInvited || s == domain.GrantVerifying) && op == RevokeRollback:
			err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
				_, err := w.move(ctx, q, g.ID, g.Version, domain.EventRollback, domain.ActorWorker, audit.OriginWorker,
					postgres.GrantPatch{Reason: revokeReason[op]}, nil)
				return err
			})
			if err != nil {
				return err
			}
			continue
		}
		switch domain.GrantState(g.State) {
		case domain.GrantRevoking, domain.GrantRevokeOverdue:
			err = w.revokeStep(ctx, g)
		case domain.GrantVerifyRevoke:
			err = w.verifyRevoke(ctx, g)
		default:
			return nil
		}
		if err != nil {
			return err
		}
	}
	return fmt.Errorf("jobs: revoke %s: no progress after %d steps", id, maxSteps)
}

func (w *Worker) revokeStep(ctx context.Context, g db.Grant) error {
	q := w.q()
	p, t, _, ent, err := w.target(ctx, q, g)
	if err != nil {
		return err
	}
	a, err := q.GrantAssignment(ctx, g.ID)
	switch {
	case noRows(err):
		return w.revokeUnowned(ctx, g, p, t, ent)
	case err != nil:
		return err
	}

	// Release this grant's reference under the assignment lock; the edge is
	// only removed when no other ACTIVE reference remains (T-05).
	var shared bool
	var revOp db.ProviderOperation
	err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
			return err
		}
		la, err := q.GetAssignmentForUpdate(ctx, db.GetAssignmentForUpdateParams{Provider: g.Provider, EdgeKey: g.EdgeKey})
		if err != nil || la.ID != a.ID {
			return fmt.Errorf("jobs: assignment for %s changed: %w", g.EdgeKey, errors.Join(err, domain.ErrConcurrentStateChanged))
		}
		if err := q.ReleaseGrantRefs(ctx, db.ReleaseGrantRefsParams{GrantID: g.ID, AssignmentID: a.ID}); err != nil {
			return err
		}
		n, err := q.CountActiveRefs(ctx, a.ID)
		if err != nil {
			return err
		}
		if n > 0 {
			shared = true
			_, err := w.move(ctx, q, g.ID, g.Version, domain.EventReleaseShared, domain.ActorWorker, audit.OriginWorker,
				postgres.GrantPatch{Reason: reasonPtr(domain.ReasonReleasedShared)}, nil)
			return err
		}
		if la.State == "PRESENT_VERIFIED" {
			if err := q.SetAssignmentState(ctx, db.SetAssignmentStateParams{State: "REVOKING", ID: a.ID}); err != nil {
				return err
			}
		}
		revOp, err = q.LatestOperation(ctx, db.LatestOperationParams{GrantID: g.ID, Kind: string(providers.OpRevoke)})
		if err == nil && (revOp.State == "INTENT" || revOp.State == "SENT") {
			return nil
		}
		if err != nil && !noRows(err) {
			return err
		}
		revOp, err = q.InsertOperation(ctx, db.InsertOperationParams{GrantID: g.ID, AssignmentID: &a.ID,
			Kind: string(providers.OpRevoke), EdgeKey: g.EdgeKey, ExpectedPreHash: a.PostStateHash,
			ExpectedPost: []byte(`{"present":false}`), ApprovedDiffHash: g.ApprovedDiffHash})
		return err
	})
	if err != nil || shared {
		return err
	}
	revOp, release, err := w.claim(ctx, g, revOp)
	defer release()
	if err != nil {
		return err
	}

	// T-24 / TF-001: narrow Go guard only; fresh eligible evidence and a proven
	// broker-owned removable edge are required. Stale evidence holds too.
	gerr := w.Guard.AuthorizeOwnedRevocation(ctx, t.ResourceKeys, g.EdgeKey)
	if gerr == nil && t.Provider == domain.ProviderAWS {
		if gerr, err = awsBrokerPolicyProtected(ctx, w.q(), t); err != nil {
			return err
		}
	}
	if gerr == nil && t.Provider == domain.ProviderEKS {
		if gerr, err = eksEntryProtected(ctx, w.q(), g.EdgeKey); err != nil {
			return err
		}
	}
	if gerr != nil {
		return w.holdGuard(ctx, g, gerr)
	}
	if t.Provider == domain.ProviderGitHub {
		_, unlock, err := w.githubTeamLock(ctx, g.EdgeKey)
		defer unlock()
		if err != nil {
			return err
		}
	}
	op := w.operation(revOp, providers.OpRevoke, t, ent, g)
	obs, err := p.Inspect(ctx, t)
	if err != nil {
		return err
	}
	if t.Provider == domain.ProviderEKS && obs.Present {
		// The protect tag as AWS shows it now, not as discovered (Codex P3 H6).
		if gerr, err := eksFreshProtected(ctx, w.q(), g.EdgeKey, obs); err != nil || gerr != nil {
			if err != nil {
				return err
			}
			return w.holdGuard(ctx, g, gerr)
		}
	}
	if t.Provider == domain.ProviderGitHub && obs.Present {
		if gerr, err := githubFreshProtected(ctx, w.q(), g.EdgeKey, obs); err != nil || gerr != nil {
			if err != nil {
				return err
			}
			return w.holdGuard(ctx, g, gerr)
		}
	}
	if obs.Present && (a.PostStateHash == nil || obs.Hash != *a.PostStateHash) {
		// Readback differs from the post-state we verified: someone else may
		// own part of this edge now. Never delete speculatively (T-32).
		return w.ambiguous(ctx, g, &a, obs)
	}
	var res providers.OperationResult
	if obs.Present { // absent: a revoke that landed before a crash (T-25)
		if res, err = p.Revoke(ctx, op); err != nil {
			if w.Metrics != nil {
				w.Metrics.ProviderWriteErrors.Inc()
			}
			if errors.Is(err, ErrPermanent) {
				return w.hold(ctx, g.ID, domain.ReasonRevokePermanentFailure, audit.TopicRevokeOverdue, err)
			}
			return err
		}
	}
	return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
			return err
		}
		if revOp.State == "INTENT" {
			if _, err := q.UpdateOperationState(ctx, db.UpdateOperationStateParams{ToState: "SENT",
				ProviderRequestID: &res.ProviderRequestID, ID: revOp.ID, FromState: "INTENT"}); err != nil {
				return err
			}
		}
		_, err := w.move(ctx, q, g.ID, g.Version, domain.EventRevokeSent, domain.ActorWorker, audit.OriginWorker, postgres.GrantPatch{}, nil)
		return err
	})
}

// holdGuard holds a revocation-side write the guard denied: stale evidence
// is EVIDENCE_STALE, anything else REVOKE_GUARD_DENIED, with an alert.
func (w *Worker) holdGuard(ctx context.Context, g db.Grant, gerr error) error {
	w.countGuardBlock(gerr)
	reason := domain.ReasonRevokeGuardDenied
	if guardReason(gerr) == domain.ReasonEvidenceStale {
		reason = domain.ReasonEvidenceStale
	}
	return w.hold(ctx, g.ID, reason, audit.TopicRevokeOverdue, gerr)
}

// revokeUnowned handles a grant that never recorded an owned edge (rollback
// from INVITED/VERIFYING, or a crash between apply and verify). A pending
// invitation this grant's APPLY created is withdrawn at the provider first
// (T-13), and its withdrawal persisted before any readback; an edge proven
// ours (an invitation accepted meanwhile, or a landed write) is then adopted
// and removed through the owned path (T-14), never once the invitation was
// withdrawn. REVOKED only once readback shows neither the edge nor any pending
// invitation (CORE-005); anything else is held with an alert.
func (w *Worker) revokeUnowned(ctx context.Context, g db.Grant, p providers.Provider, t providers.Target, ent domain.Entitlement) error {
	q := w.q()
	applyOp, err := q.LatestOperation(ctx, db.LatestOperationParams{GrantID: g.ID, Kind: string(providers.OpApply)})
	hasApply := err == nil && (applyOp.State == "INTENT" || applyOp.State == "SENT")
	if err != nil && !noRows(err) {
		return err
	}
	// Our recorded invitation is withdrawn whatever the op state, including
	// AMBIGUOUS after an external edge appeared beside it: cancelling it never
	// touches the edge, and leaving it live outlives the manual review.
	var inv *db.Invite
	if err == nil && applyOp.Outcome != nil && *applyOp.Outcome == string(providers.OutcomeInvited) {
		i, err := q.GrantInvite(ctx, g.ID)
		if err != nil { // recorded with the INVITED outcome in one tx
			return fmt.Errorf("jobs: grant %s invited without an invite row: %w", g.ID, err)
		}
		if i.State == "PENDING" || i.State == "EXPIRED" {
			inv = &i
		}
	}
	if inv != nil {
		if gerr := w.Guard.AuthorizeInvitationCancel(ctx, t.ResourceKeys, g.EdgeKey); gerr != nil {
			return w.holdGuard(ctx, g, gerr)
		}
		res, err := p.CancelInvitation(ctx, w.operation(applyOp, providers.OpApply, t, ent, g), inv.ProviderInvitationID)
		if err != nil {
			if w.Metrics != nil {
				w.Metrics.ProviderWriteErrors.Inc()
			}
			if errors.Is(err, ErrPermanent) {
				return w.hold(ctx, g.ID, domain.ReasonRevokePermanentFailure, audit.TopicRevokeOverdue, err)
			}
			return err
		}
		if res.Outcome == providers.OutcomeApplied && inv.CancelledAt == nil {
			// Withdrawn: persisted before any readback, so a retry knows that
			// an edge appearing from now on did not come from our invitation.
			if err := q.MarkInviteWithdrawn(ctx, g.ID); err != nil {
				return err
			}
			now := w.now()
			inv.CancelledAt = &now
		}
	}
	if hasApply && applyOp.State == "SENT" && (inv == nil || inv.CancelledAt == nil) {
		// Our own APPLY may have landed: adopt the edge only with proof of our
		// write (recorded outcome or creation evidence) and a readback showing
		// exactly what we wrote, then revoke it through the guard. Anything
		// else present is not ours (SEC-003), nor is any edge once our
		// invitation was withdrawn: it is held as ambiguous below.
		op, err := withInvitation(ctx, q, g, applyOp, w.operation(applyOp, providers.OpApply, t, ent, g))
		if err != nil {
			return err
		}
		v, err := p.VerifyApply(ctx, op)
		if err != nil {
			return err
		}
		if v.Present && v.MatchesExpected && applied(applyOp, v.Observed) {
			now := w.now()
			return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
				if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
					return err
				}
				return recordOwned(ctx, q, g, applyOp, v, now)
			})
		}
	}
	v, err := p.VerifyRevoke(ctx, w.operation(db.ProviderOperation{}, providers.OpRevoke, t, ent, g))
	if err != nil {
		return err
	}
	if v.Present {
		return w.ambiguous(ctx, g, nil, v.Observed)
	}
	if v.Observed.Invitation != "" {
		// Ours still pending, or one we cannot tell apart from ours: fail closed.
		return w.hold(ctx, g.ID, domain.ReasonRevokePermanentFailure, audit.TopicRevokeOverdue,
			fmt.Errorf("jobs: invitation for %s still pending after cancellation", g.EdgeKey))
	}
	// Proven absent, no invitation pending, nothing of ours recorded.
	now := w.now()
	err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if hasApply {
			if err := notApplied(applyOp, errors.New("rolled back before verification"))(ctx, q); err != nil {
				return err
			}
		}
		if inv != nil {
			if err := q.CancelInvites(ctx, g.ID); err != nil {
				return err
			}
		}
		ng, err := w.move(ctx, q, g.ID, g.Version, domain.EventRevokeSent, domain.ActorWorker, audit.OriginWorker, postgres.GrantPatch{}, nil)
		if err != nil {
			return err
		}
		_, err = w.move(ctx, q, ng.ID, ng.Version, domain.EventRevokeVerified, domain.ActorWorker, audit.OriginWorker,
			postgres.GrantPatch{RevokeVerifiedAt: &now}, nil)
		return err
	})
	if err == nil {
		w.eksCleanup(ctx, g, p, t) // an entry our APPLY created before a crash or rollback
		w.githubCleanup(ctx, g, p, t)
	}
	return err
}

// ambiguous holds the grant REVOKE_OVERDUE with AMBIGUOUS_OWNERSHIP, marks the
// assignment AMBIGUOUS (never removable) or, with none recorded, records the
// present edge OBSERVED (never owned, never removable), and opens a drift
// event for manual review (Round 38, owner-confirmed 2026-11-29).
func (w *Worker) ambiguous(ctx context.Context, g db.Grant, a *db.ProviderAssignment, obs providers.ObservedState) error {
	cause := fmt.Errorf("jobs: edge %s readback %s differs from recorded post-state", g.EdgeKey, obs.Hash)
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
			return err
		}
		var aid *uuid.UUID
		var expected []byte
		if a != nil {
			aid, expected = &a.ID, a.PostState
			if err := q.SetAssignmentState(ctx, db.SetAssignmentStateParams{State: "AMBIGUOUS", ID: a.ID}); err != nil {
				return err
			}
		} else if obs.Present {
			if err := recordObserved(ctx, q, g, obs); err != nil {
				return err
			}
		}
		if err := q.InsertDriftEvent(ctx, db.InsertDriftEventParams{Provider: g.Provider, EdgeKey: g.EdgeKey, AssignmentID: aid,
			Kind: string(domain.ReasonAmbiguousOwnership), Expected: expected, Observed: jsonb(obs.Attributes)}); err != nil {
			return err
		}
		if domain.GrantState(g.State) == domain.GrantRevokeOverdue {
			return w.setReason(ctx, q, g.ID, domain.ReasonAmbiguousOwnership, audit.TopicRevokeOverdue, cause)
		}
		now := w.now()
		if _, err := w.move(ctx, q, g.ID, g.Version, domain.EventOverdue, domain.ActorSystem, audit.OriginWorker,
			postgres.GrantPatch{Reason: reasonPtr(domain.ReasonAmbiguousOwnership), OverdueAt: &now}, nil); err != nil {
			return err
		}
		_, err := audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRevokeOverdue, Key: g.ID.String(),
			Payload: map[string]any{"grant_id": g.ID, "reason": domain.ReasonAmbiguousOwnership, "error": cause.Error()}})
		return err
	})
	if err != nil {
		return err
	}
	w.log().Error("revocation ambiguous; manual review required", "grant_id", g.ID, "edge_key", g.EdgeKey)
	return river.JobCancel(cause)
}

// verifyRevoke sets REVOKED only when readback proves the edge absent
// (CORE-005); still present goes back to REVOKING and retries (T-26).
func (w *Worker) verifyRevoke(ctx context.Context, g db.Grant) error {
	q := w.q()
	p, t, _, ent, err := w.target(ctx, q, g)
	if err != nil {
		return err
	}
	revOp, err := q.LatestOperation(ctx, db.LatestOperationParams{GrantID: g.ID, Kind: string(providers.OpRevoke)})
	if err != nil {
		return err
	}
	v, err := p.VerifyRevoke(ctx, w.operation(revOp, providers.OpRevoke, t, ent, g))
	if err != nil {
		return err
	}
	if v.Present {
		if err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
			_, err := w.move(ctx, q, g.ID, g.Version, domain.EventRetry, domain.ActorWorker, audit.OriginWorker, postgres.GrantPatch{}, nil)
			return err
		}); err != nil {
			return err
		}
		return fmt.Errorf("%w: %q", ErrStillPresent, g.EdgeKey)
	}
	now := w.now()
	err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
			return err
		}
		if revOp.State == "INTENT" || revOp.State == "SENT" {
			if _, err := q.UpdateOperationState(ctx, db.UpdateOperationStateParams{ToState: "CONFIRMED", ID: revOp.ID, FromState: revOp.State}); err != nil {
				return err
			}
		}
		if revOp.AssignmentID != nil {
			if err := q.SetAssignmentState(ctx, db.SetAssignmentStateParams{State: "REMOVED_VERIFIED", ID: *revOp.AssignmentID}); err != nil {
				return err
			}
		}
		_, err := w.move(ctx, q, g.ID, g.Version, domain.EventRevokeVerified, domain.ActorWorker, audit.OriginWorker,
			postgres.GrantPatch{RevokeVerifiedAt: &now}, nil)
		return err
	})
	if err == nil && w.Metrics != nil && g.ExpiresAt != nil {
		w.Metrics.RevocationLatencySeconds.Observe(now.Sub(*g.ExpiresAt).Seconds())
	}
	if err == nil {
		w.eksCleanup(ctx, g, p, t) // after REVOKED, never gating it
		w.githubCleanup(ctx, g, p, t)
	}
	return err
}

// Recover resumes an in-flight provider operation found by the reconciler;
// both paths read the provider back before any write.
func (w *Worker) Recover(ctx context.Context, opID uuid.UUID) error {
	op, err := w.q().GetOperation(ctx, opID)
	if err != nil {
		return missing(err)
	}
	if op.Kind == string(providers.OpApply) {
		return w.Provision(ctx, op.GrantID)
	}
	return w.Revoke(ctx, op.GrantID, "")
}
