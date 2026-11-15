package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// maxSteps bounds one job run; each step re-reads the grant.
const maxSteps = 32

// Provision drives a grant PLANNED -> PREFLIGHT -> PROVISIONING -> (INVITED)
// -> VERIFYING -> ACTIVE. ACTIVE is set only by a verified readback
// (CORE-005); any denial ends in BLOCKED with a reason code. It returns a
// River snooze while waiting on readback or an invitation.
func (w *Worker) Provision(ctx context.Context, id uuid.UUID) error {
	for range maxSteps {
		g, err := w.q().GetGrant(ctx, id)
		if err != nil {
			return missing(err)
		}
		switch domain.GrantState(g.State) {
		case domain.GrantPlanned:
			err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
				_, err := w.move(ctx, q, g.ID, g.Version, domain.EventPreflight, domain.ActorWorker, audit.OriginWorker, postgres.GrantPatch{}, nil)
				return err
			})
		case domain.GrantPreflight:
			err = w.preflight(ctx, g)
		case domain.GrantProvisioning:
			err = w.apply(ctx, g)
		case domain.GrantInvited:
			err = w.invited(ctx, g)
		case domain.GrantVerifying:
			err = w.verifyApply(ctx, g)
		default:
			return nil // terminal, blocked, or on the revoke side
		}
		if err != nil {
			return err
		}
	}
	return fmt.Errorf("jobs: provision %s: no progress after %d steps", id, maxSteps)
}

func (w *Worker) guardOp(g db.Grant, t providers.Target, req db.Request) guard.Operation {
	// Emergency grants were admin-authorized with a reason at the API (ID-004,
	// emergency cap CHECKed in the DB); the worker re-runs the same hard guard
	// from that stored, server-written request.
	return guard.Operation{ResourceKeys: t.ResourceKeys, EdgeKey: g.EdgeKey, Emergency: g.Emergency, Admin: g.Emergency,
		Reason: req.Reason, Duration: time.Duration(g.ApprovedDurationSeconds) * time.Second}
}

func denyRecord(code string, guardResult string, snap guard.Snapshot, guardErr error, reasons ...string) audit.DecisionRecord {
	r := audit.DecisionRecord{ID: uuid.New(), Entrypoint: EntrypointProvision, Action: ActionProvision, Code: code,
		InputDigest: snap.EvidenceDigest, InputEvidence: snap, GuardResult: guardResult, Reasons: reasons}
	if guardErr != nil {
		r.GuardError = guardErr.Error()
	}
	return r
}

func (w *Worker) preflight(ctx context.Context, g db.Grant) error {
	p, t, req, ent, err := w.target(ctx, w.q(), g)
	switch {
	case errors.Is(err, errNoProvider):
		return w.block(ctx, g, domain.ReasonProviderUnavailable, nil, nil)
	case err != nil:
		return err
	}
	obs, err := p.Inspect(ctx, t)
	if err != nil {
		return w.providerFailure(ctx, g, err, nil)
	}
	snap, gerr := w.Guard.Check(ctx, w.guardOp(g, t, req))
	if gerr != nil && !errors.Is(gerr, guard.ErrEdgeExists) {
		w.countGuardBlock(gerr)
		return w.block(ctx, g, guardReason(gerr), ptr(denyRecord("DENY", "DENY", snap, gerr, "GUARD_DENIED")), nil)
	}
	share := false
	switch {
	case obs.Present:
		// The edge exists at the provider. Only an exact broker-owned
		// PRESENT_VERIFIED edge may be shared (T-05); anything else is
		// preexisting access we never own or remove (T-04).
		a, err := w.q().GetAssignmentForUpdate(ctx, db.GetAssignmentForUpdateParams{Provider: g.Provider, EdgeKey: g.EdgeKey})
		if err != nil && !noRows(err) {
			return err
		}
		share = err == nil && snap.Edge == guard.EdgeBrokerOwned && exactOwned(a, obs)
		if !share {
			return w.block(ctx, g, domain.ReasonAlreadyHasAccess,
				ptr(denyRecord("DENY", "DENY", snap, gerr, string(domain.ReasonAlreadyHasAccess))),
				func(ctx context.Context, q *db.Queries) error { return recordObserved(ctx, q, g, obs) })
		}
	case gerr != nil:
		// LeaseGate holds a live assignment the provider does not show.
		return w.block(ctx, g, domain.ReasonScopeConflict, ptr(denyRecord("DENY", "DENY", snap, gerr, "SCOPE_CONFLICT")), nil)
	}

	rec, aerr := w.authorize(ctx, Provision{GrantID: g.ID, RequestID: req.ID, RequesterID: req.RequesterID,
		BeneficiaryID: req.BeneficiaryID, Provider: t.Provider, EdgeKey: g.EdgeKey, ResourceKeys: t.ResourceKeys,
		Entitlement: ent, DurationSeconds: g.ApprovedDurationSeconds, Emergency: g.Emergency, Reason: req.Reason,
		Snapshot: snap})
	if aerr != nil {
		return w.block(ctx, g, policyReason(aerr), &rec, nil)
	}

	if share {
		return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
			if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
				return err
			}
			a, err := q.GetAssignmentForUpdate(ctx, db.GetAssignmentForUpdateParams{Provider: g.Provider, EdgeKey: g.EdgeKey})
			if err != nil || !exactOwned(a, obs) {
				return fmt.Errorf("jobs: shared edge %s changed during preflight: %w", g.EdgeKey, errors.Join(err, domain.ErrConcurrentStateChanged))
			}
			if err := audit.RecordDecision(ctx, q, rec); err != nil {
				return err
			}
			if _, err := q.InsertAssignmentRef(ctx, db.InsertAssignmentRefParams{GrantID: g.ID, AssignmentID: a.ID}); err != nil {
				return err
			}
			_, err = w.move(ctx, q, g.ID, g.Version, domain.EventShare, domain.ActorWorker, audit.OriginWorker, postgres.GrantPatch{}, &rec.ID)
			return err
		})
	}

	plan, err := p.Plan(ctx, providers.ApprovedRequest{GrantID: g.ID, Target: t, Entitlement: ent,
		Duration: time.Duration(g.ApprovedDurationSeconds) * time.Second, ApprovedDiffHash: g.ApprovedDiffHash}, obs)
	if err != nil {
		return w.providerFailure(ctx, g, err, nil)
	}
	ev, err := p.Preflight(ctx, plan)
	if err != nil {
		return w.providerFailure(ctx, g, err, nil)
	}
	if ev.Observed.Present {
		return fmt.Errorf("jobs: edge %s appeared during preflight: %w", g.EdgeKey, domain.ErrConcurrentStateChanged)
	}
	return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
			return err
		}
		if _, err := q.GetAssignmentForUpdate(ctx, db.GetAssignmentForUpdateParams{Provider: g.Provider, EdgeKey: g.EdgeKey}); !noRows(err) {
			return fmt.Errorf("jobs: edge %s gained an assignment during preflight: %w", g.EdgeKey, errors.Join(err, domain.ErrConcurrentStateChanged))
		}
		if err := audit.RecordDecision(ctx, q, rec); err != nil {
			return err
		}
		if err := q.InsertGrantPlan(ctx, db.InsertGrantPlanParams{GrantID: g.ID, ApprovedDiffHash: g.ApprovedDiffHash,
			Diff: jsonb(plan.Operations), PreflightEvidence: jsonb(ev.Observed), EvidenceDigest: &ev.Digest,
			Rollback: jsonb(plan.Rollback)}); err != nil {
			return err
		}
		pre := obs.Hash
		if _, err := q.InsertOperation(ctx, db.InsertOperationParams{GrantID: g.ID, Kind: string(providers.OpApply),
			EdgeKey: g.EdgeKey, ExpectedPreHash: &pre, ExpectedPost: jsonb(map[string]any{"principal_id": t.PrincipalID, "entitlement": ent}),
			ApprovedDiffHash: g.ApprovedDiffHash}); err != nil {
			return err
		}
		_, err := w.move(ctx, q, g.ID, g.Version, domain.EventPass, domain.ActorWorker, audit.OriginWorker, postgres.GrantPatch{}, &rec.ID)
		return err
	})
}

// authorize runs the provision-time policy check; nil Authorizer is a policy
// evaluation error (OPA unavailable), never an allow.
func (w *Worker) authorize(ctx context.Context, p Provision) (audit.DecisionRecord, error) {
	if w.Authorizer == nil {
		return denyRecord("DENY_POLICY_ERROR", "PASS", p.Snapshot, nil, errPolicyUnavailable.Error()), errPolicyUnavailable
	}
	rec, err := w.Authorizer.AuthorizeProvision(ctx, p)
	if rec.ID == uuid.Nil {
		rec.ID = uuid.New()
	}
	if rec.Entrypoint == "" {
		rec.Entrypoint = EntrypointProvision
	}
	if rec.Action == "" {
		rec.Action = ActionProvision
	}
	rec.GuardResult = "PASS"
	rec.Allow = rec.Allow && err == nil // an error is a deny whatever the record says
	switch {
	case rec.Allow:
		rec.Code = "ALLOW"
	case rec.Code != "DENY_POLICY_ERROR":
		rec.Code = "DENY"
	}
	if err == nil && !rec.Allow {
		err = fmt.Errorf("%w: provision", policy.ErrPolicyDenied)
	}
	return rec, err
}

// exactOwned reports a broker-owned verified edge whose recorded post-state
// equals the observed state.
func exactOwned(a db.ProviderAssignment, obs providers.ObservedState) bool {
	return a.BrokerCreated && a.State == "PRESENT_VERIFIED" && a.PostStateHash != nil && *a.PostStateHash == obs.Hash
}

// recordObserved stores a preexisting edge as OBSERVED: never owned, never removable.
func recordObserved(ctx context.Context, q *db.Queries, g db.Grant, obs providers.ObservedState) error {
	if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
		return err
	}
	_, err := q.GetAssignmentForUpdate(ctx, db.GetAssignmentForUpdateParams{Provider: g.Provider, EdgeKey: g.EdgeKey})
	if !noRows(err) {
		return err
	}
	_, err = q.InsertAssignment(ctx, db.InsertAssignmentParams{Provider: g.Provider, EdgeKey: g.EdgeKey, State: "OBSERVED",
		OriginalSnapshot: jsonb(obs.Attributes), OriginalSnapshotHash: &obs.Hash, ProviderIds: []byte(`{}`)})
	return err
}

// block moves the grant to BLOCKED (and mirrors the request) with reason, in
// one tx with the decision record and any extra writes. The job completes.
func (w *Worker) block(ctx context.Context, g db.Grant, reason domain.ReasonCode, rec *audit.DecisionRecord,
	extra func(context.Context, *db.Queries) error) error {
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		var decision *uuid.UUID
		if rec != nil {
			if err := audit.RecordDecision(ctx, q, *rec); err != nil {
				return err
			}
			decision = &rec.ID
		}
		if extra != nil {
			if err := extra(ctx, q); err != nil {
				return err
			}
		}
		if _, err := w.move(ctx, q, g.ID, g.Version, domain.EventBlock, domain.ActorWorker, audit.OriginWorker,
			postgres.GrantPatch{Reason: &reason}, decision); err != nil {
			return err
		}
		req, err := q.GetRequestForUpdate(ctx, g.RequestID)
		if err != nil || req.Status != string(domain.RequestApproved) {
			return err
		}
		r := string(reason)
		nr, err := postgres.TransitionRequest(ctx, q, req.ID, req.Version, domain.EventBlock, domain.ActorWorker, postgres.RequestPatch{StatusReason: &r})
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, q, audit.Event{EntityType: "request", EntityID: req.ID, Action: "request.block",
			ActorKind: domain.ActorWorker, Origin: audit.OriginWorker, Before: map[string]any{"status": req.Status},
			After: map[string]any{"status": nr.Status, "reason": r}, DecisionID: decision, CorrelationID: g.ID.String(),
			Reason: r, OccurredAt: w.now()})
		return err
	})
	if err == nil {
		w.log().Warn("grant blocked", "grant_id", g.ID, "reason", reason)
	}
	return err
}

func (w *Worker) countGuardBlock(err error) {
	if w.Metrics == nil {
		return
	}
	if errors.Is(err, guard.ErrProtectedTerraform) {
		w.Metrics.TerraformBlocks.Inc()
	} else {
		w.Metrics.OwnershipUnknownBlocks.Inc()
	}
}

// providerFailure: permanent => BLOCKED EXTERNAL_PREREQUISITE (plus extra
// writes, e.g. marking the op NOT_APPLIED); transient => River retry.
func (w *Worker) providerFailure(ctx context.Context, g db.Grant, err error, extra func(context.Context, *db.Queries) error) error {
	if w.Metrics != nil {
		w.Metrics.ProviderWriteErrors.Inc()
	}
	if errors.Is(err, ErrPermanent) {
		return w.block(ctx, g, domain.ReasonExternalPrerequisite, nil, extra)
	}
	return err
}

func notApplied(op db.ProviderOperation, cause error) func(context.Context, *db.Queries) error {
	return func(ctx context.Context, q *db.Queries) error {
		msg := cause.Error()
		_, err := q.UpdateOperationState(ctx, db.UpdateOperationStateParams{ToState: "NOT_APPLIED", LastError: &msg, ID: op.ID, FromState: op.State})
		return err
	}
}

func (w *Worker) apply(ctx context.Context, g db.Grant) error {
	q := w.q()
	p, t, req, ent, err := w.target(ctx, q, g)
	if err != nil {
		return err
	}
	opRow, err := q.LatestOperation(ctx, db.LatestOperationParams{GrantID: g.ID, Kind: string(providers.OpApply)})
	if err != nil {
		return fmt.Errorf("jobs: grant %s PROVISIONING without an APPLY operation: %w", g.ID, err)
	}
	op := w.operation(opRow, providers.OpApply, t, ent, g)
	// Readback first: a write that landed before a crash is not repeated (T-25).
	obs, err := p.Inspect(ctx, t)
	if err != nil {
		return err
	}
	res := providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}
	if !obs.Present {
		// TF-001: the hard guard runs again immediately before the write.
		if _, gerr := w.Guard.Check(ctx, w.guardOp(g, t, req)); gerr != nil {
			w.countGuardBlock(gerr)
			return w.block(ctx, g, guardReason(gerr), ptr(denyRecord("DENY", "DENY", guard.Snapshot{}, gerr, "GUARD_DENIED")),
				notApplied(opRow, gerr))
		}
		if res, err = p.Apply(ctx, op); err != nil {
			return w.providerFailure(ctx, g, err, notApplied(opRow, err))
		}
	}
	return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
			return err
		}
		if opRow.State == "INTENT" {
			if _, err := q.UpdateOperationState(ctx, db.UpdateOperationStateParams{ToState: "SENT",
				ProviderRequestID: &res.ProviderRequestID, ID: opRow.ID, FromState: "INTENT"}); err != nil {
				return err
			}
		}
		if res.Outcome == providers.OutcomeInvited {
			if err := q.InsertInvite(ctx, db.InsertInviteParams{GrantID: g.ID, ProviderInvitationID: res.InvitationID,
				Deadline: w.now().Add(w.inviteTTL()), Evidence: jsonb(res)}); err != nil {
				return err
			}
			_, err := w.move(ctx, q, g.ID, g.Version, domain.EventInvited, domain.ActorWorker, audit.OriginWorker,
				postgres.GrantPatch{Reason: reasonPtr(domain.ReasonInvitationPending)}, nil)
			return err
		}
		_, err := w.move(ctx, q, g.ID, g.Version, domain.EventApplied, domain.ActorWorker, audit.OriginWorker, postgres.GrantPatch{}, nil)
		return err
	})
}

func (w *Worker) inviteTTL() time.Duration {
	if w.InviteTTL > 0 {
		return w.InviteTTL
	}
	return 7 * 24 * time.Hour
}

// invited waits for acceptance: an invitation is never access (T-13).
func (w *Worker) invited(ctx context.Context, g db.Grant) error {
	q := w.q()
	p, t, _, ent, err := w.target(ctx, q, g)
	if err != nil {
		return err
	}
	opRow, err := q.LatestOperation(ctx, db.LatestOperationParams{GrantID: g.ID, Kind: string(providers.OpApply)})
	if err != nil {
		return err
	}
	v, err := p.VerifyApply(ctx, w.operation(opRow, providers.OpApply, t, ent, g))
	if err != nil {
		return err
	}
	if !v.Present || !v.MatchesExpected {
		return river.JobSnooze(w.verifyPoll())
	}
	return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := q.AcceptInvites(ctx, g.ID); err != nil {
			return err
		}
		_, err := w.move(ctx, q, g.ID, g.Version, domain.EventAccepted, domain.ActorWorker, audit.OriginWorker, postgres.GrantPatch{}, nil)
		return err
	})
}

// verifyApply sets ACTIVE only on a readback that shows the exact expected
// edge; the access clock starts here (spec 8.2 invariant 2).
func (w *Worker) verifyApply(ctx context.Context, g db.Grant) error {
	q := w.q()
	p, t, _, ent, err := w.target(ctx, q, g)
	if err != nil {
		return err
	}
	_, err = q.GrantAssignment(ctx, g.ID)
	shared := err == nil
	if err != nil && !noRows(err) {
		return err
	}
	var opRow db.ProviderOperation
	if !shared {
		if opRow, err = q.LatestOperation(ctx, db.LatestOperationParams{GrantID: g.ID, Kind: string(providers.OpApply)}); err != nil {
			return err
		}
	}
	v, err := p.VerifyApply(ctx, w.operation(opRow, providers.OpApply, t, ent, g))
	if err != nil {
		return err
	}
	if v.Present && v.MatchesExpected {
		now := w.now()
		err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
			if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
				return err
			}
			if !shared {
				if err := recordOwned(ctx, q, g, opRow, v, now); err != nil {
					return err
				}
			}
			_, err := w.move(ctx, q, g.ID, g.Version, domain.EventVerified, domain.ActorWorker, audit.OriginWorker,
				postgres.GrantPatch{ActivatedAt: &now}, nil)
			return err
		})
		if err == nil && w.Metrics != nil {
			w.Metrics.ProvisioningSeconds.Observe(now.Sub(g.CreatedAt).Seconds())
		}
		return err
	}
	if w.VerifyTimeout > 0 && w.now().Sub(g.UpdatedAt) > w.VerifyTimeout {
		return w.hold(ctx, g.ID, domain.ReasonVerifyTimeout, audit.TopicGrantStateChanged,
			fmt.Errorf("jobs: edge %s not verified within %v", g.EdgeKey, w.VerifyTimeout))
	}
	return river.JobSnooze(w.verifyPoll())
}

// recordOwned stores the verified broker-created edge, this grant's reference
// and confirms the APPLY operation.
func recordOwned(ctx context.Context, q *db.Queries, g db.Grant, opRow db.ProviderOperation, v providers.Verification, now time.Time) error {
	a, err := q.InsertAssignment(ctx, db.InsertAssignmentParams{Provider: g.Provider, EdgeKey: g.EdgeKey, BrokerCreated: true,
		State: "PRESENT_VERIFIED", Removable: true, OriginalSnapshotHash: opRow.ExpectedPreHash,
		PostState: jsonb(v.Observed.Attributes), PostStateHash: &v.Observed.Hash, ProviderIds: []byte(`{}`),
		CreatedByOperationID: &opRow.ID, OwnedSince: &now, VerifiedAt: &now})
	if err != nil {
		return err
	}
	if _, err := q.InsertAssignmentRef(ctx, db.InsertAssignmentRefParams{GrantID: g.ID, AssignmentID: a.ID}); err != nil {
		return err
	}
	if opRow.State == "CONFIRMED" {
		return nil
	}
	_, err = q.UpdateOperationState(ctx, db.UpdateOperationStateParams{ToState: "CONFIRMED", ID: opRow.ID, FromState: opRow.State})
	return err
}
