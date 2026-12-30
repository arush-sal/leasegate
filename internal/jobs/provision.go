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
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/eks"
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

// guardOp is the hard-guard input for g. Admin comes only from the request's
// recorded, allowed server decision (the actor held the admin role; for an
// emergency, the emergency.create decision), never from the grant's emergency
// flag: no recorded decision is not admin, so an emergency grant fails closed.
func (w *Worker) guardOp(ctx context.Context, g db.Grant, t providers.Target, req db.Request) (guard.Operation, error) {
	admin, err := w.q().RequestAdminAuthorized(ctx, req.ID)
	if err != nil && !noRows(err) {
		return guard.Operation{}, err
	}
	return guard.Operation{ResourceKeys: t.ResourceKeys, EdgeKey: g.EdgeKey, Emergency: g.Emergency, Admin: admin,
		Reason: req.Reason, Duration: time.Duration(g.ApprovedDurationSeconds) * time.Second}, nil
}

// edgeBusy reports another grant's APPLY in flight on g's edge: provisioning
// is serialized per edge, so g waits (snooze) and later shares the verified
// assignment (T-05). An in-flight op on a held grant never clears by itself,
// so g blocks SCOPE_CONFLICT instead of waiting forever.
func (w *Worker) edgeBusy(ctx context.Context, q *db.Queries, g db.Grant) (held bool, err error) {
	other, err := q.InflightApplyForEdge(ctx, db.InflightApplyForEdgeParams{EdgeKey: g.EdgeKey, GrantID: g.ID})
	switch {
	case noRows(err):
		return false, nil
	case err != nil:
		return false, err
	case other.ReasonCode != nil && slices.Contains(heldReasons, *other.ReasonCode):
		return true, nil
	}
	return false, river.JobSnooze(w.verifyPoll())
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
	case errors.Is(err, ErrPermanent):
		return w.block(ctx, g, domain.ReasonExternalPrerequisite, nil, nil)
	case err != nil:
		return err
	}
	// rc.6 end-all: a disabled beneficiary never gets access, even from a
	// grant approved before it was disabled.
	if ben, err := w.q().GetIdentity(ctx, req.BeneficiaryID); err != nil {
		return err
	} else if ben.Status != "active" {
		return w.block(ctx, g, domain.ReasonPolicyDenied, ptr(denyRecord("DENY", "SKIPPED", guard.Snapshot{}, nil, "BENEFICIARY_DISABLED")), nil)
	}
	prepare := map[domain.ProviderKind]func(context.Context, *db.Queries, db.Request, providers.Target) (domain.ReasonCode, error){
		domain.ProviderAWS: w.awsPrepare, domain.ProviderEKS: w.eksPrepare, domain.ProviderGitHub: w.githubPrepare}[t.Provider]
	if prepare != nil {
		if reason, err := prepare(ctx, w.q(), req, t); err != nil || reason != "" {
			if err != nil {
				return err
			}
			return w.block(ctx, g, reason, nil, nil)
		}
	}
	obs, err := p.Inspect(ctx, t)
	if err != nil {
		return w.providerFailure(ctx, g, err, nil)
	}
	// After reading the edge, never before: another grant's APPLY op is
	// committed before its write is sent and stays in flight until the tx
	// that records the owned assignment, so a present edge it wrote shows up
	// here as its in-flight op (wait) or its assignment (share), never as
	// preexisting access.
	if held, err := w.edgeBusy(ctx, w.q(), g); held || err != nil {
		if held {
			return w.block(ctx, g, domain.ReasonScopeConflict, nil, nil)
		}
		return err
	}
	if t.Provider == domain.ProviderEKS {
		if reason, err := w.eksCheck(ctx, w.q(), t, ent, obs); err != nil || reason != "" {
			if err != nil {
				return err
			}
			return w.block(ctx, g, reason, ptr(denyRecord("DENY", "DENY", guard.Snapshot{}, nil, string(reason), "EKS_CHECK")), nil)
		}
	}
	if t.Provider == domain.ProviderGitHub {
		if reason, err := w.githubCheck(ctx, w.q(), req, t, ent, obs); err != nil || reason != "" {
			if err != nil {
				return err
			}
			return w.block(ctx, g, reason, ptr(denyRecord("DENY", "DENY", guard.Snapshot{}, nil, string(reason), "GITHUB_CHECK")),
				githubBlockAlert(g, reason, "preflight"))
		}
	}
	gop, err := w.guardOp(ctx, g, t, req)
	if err != nil {
		return err
	}
	snap, gerr := w.Guard.Check(ctx, gop)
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
		// Edge keys do not bind principal or entitlement: share only an edge
		// that is exactly this grant's own expected post-state, or a grant
		// that can never verify would keep another grant's edge alive. The
		// share tx re-checks the hash under the edge lock.
		v, err := p.VerifyApply(ctx, w.operation(db.ProviderOperation{}, providers.OpApply, t, ent, g))
		if err != nil {
			return err
		}
		if !v.Present || !v.MatchesExpected || v.Observed.Hash != obs.Hash {
			return w.block(ctx, g, domain.ReasonScopeConflict,
				ptr(denyRecord("DENY", "DENY", snap, gerr, string(domain.ReasonScopeConflict))), nil)
		}
		// The share path of the guard: every hard check of a grant, on a
		// verified broker-owned assignment, and no provider write.
		gop.Share = true
		if snap, gerr = w.Guard.Check(ctx, gop); gerr != nil {
			w.countGuardBlock(gerr)
			return w.block(ctx, g, guardReason(gerr), ptr(denyRecord("DENY", "DENY", snap, gerr, "GUARD_DENIED")), nil)
		}
	case gerr != nil:
		// LeaseGate holds a live assignment the provider does not show.
		return w.block(ctx, g, domain.ReasonScopeConflict, ptr(denyRecord("DENY", "DENY", snap, gerr, "SCOPE_CONFLICT")), nil)
	}

	var iamCtx *policy.IAMContext
	if t.Provider == domain.ProviderAWS {
		var reason domain.ReasonCode
		if iamCtx, reason, err = w.awsReview(ctx, w.q(), p, t, ent, req); err != nil {
			return err
		}
		if reason != "" {
			return w.block(ctx, g, reason, ptr(denyRecord("DENY", "PASS", snap, nil, string(reason), "IAM_REVIEW_MISMATCH")), nil)
		}
		// IAM-005: the bound disclosed after revoke is this review's, recorded before any write and frozen once
		// the grant is active (grants_residual_frozen); a later live review no longer bounds issued sessions.
		res := iamCtx.Review.Residual
		if err := w.q().SetGrantResidual(ctx, db.SetGrantResidualParams{ID: g.ID, ResidualKind: &res.Kind,
			ResidualMaxSeconds: &res.MaxSeconds}); err != nil {
			return err
		}
	}

	rec, aerr := w.authorize(ctx, Provision{GrantID: g.ID, RequestID: req.ID, RequesterID: req.RequesterID,
		BeneficiaryID: req.BeneficiaryID, Provider: t.Provider, EdgeKey: g.EdgeKey, ResourceKeys: t.ResourceKeys,
		Entitlement: ent, DurationSeconds: g.ApprovedDurationSeconds, Emergency: g.Emergency, Reason: req.Reason,
		Share: share, Snapshot: snap, IAM: iamCtx})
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
		// Serialized under the edge lock: a concurrent grant's APPLY wins.
		if held, err := w.edgeBusy(ctx, q, g); err != nil || held {
			return errors.Join(err, fmt.Errorf("jobs: edge %s has another grant's APPLY in flight: %w", g.EdgeKey,
				domain.ErrConcurrentStateChanged))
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

// joinExtra runs block extras in order.
func joinExtra(fs ...func(context.Context, *db.Queries) error) func(context.Context, *db.Queries) error {
	return func(ctx context.Context, q *db.Queries) error {
		for _, f := range fs {
			if err := f(ctx, q); err != nil {
				return err
			}
		}
		return nil
	}
}

func notApplied(op db.ProviderOperation, cause error) func(context.Context, *db.Queries) error {
	return func(ctx context.Context, q *db.Queries) error {
		msg := cause.Error()
		_, err := q.UpdateOperationState(ctx, db.UpdateOperationStateParams{ToState: "NOT_APPLIED", LastError: &msg, ID: op.ID, FromState: op.State})
		return err
	}
}

// apply writes the edge. The op row goes INTENT -> SENT (the write marker)
// in its own committed tx before Apply is called, and its outcome is recorded
// with the move to VERIFYING/INVITED once Apply returned success. A marker
// alone proves nothing (the call may never have happened, or failed): a
// present edge is ours only with that recorded outcome or provider creation
// evidence bound to this operation (SEC-003). A retry or recovery reads back
// first and only writes again when the edge is absent (T-25).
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
	opRow, release, err := w.claim(ctx, g, opRow)
	defer release()
	if err != nil {
		return err
	}
	if opRow.State != "INTENT" && opRow.State != "SENT" {
		return fmt.Errorf("jobs: APPLY operation for grant %s is %s: %w", g.ID, opRow.State, domain.ErrConcurrentStateChanged)
	}
	if t.Provider == domain.ProviderEKS {
		// One writer per access entry from this readback through Apply,
		// shared with entry cleanup (Codex P3 H1/H3).
		e, _ := eks.ParseEdgeKey(t.EdgeKey) // parsed by eksTarget
		_, unlock, err := w.eksEntryLock(ctx, e.EntryKey())
		defer unlock()
		if err != nil {
			return err
		}
	}
	if t.Provider == domain.ProviderGitHub {
		// One writer per temp team from this readback through Apply, shared
		// with temp team cleanup (EKS entry-lock pattern).
		_, unlock, err := w.githubTeamLock(ctx, t.EdgeKey)
		defer unlock()
		if err != nil {
			return err
		}
	}
	op := w.operation(opRow, providers.OpApply, t, ent, g)
	obs, err := p.Inspect(ctx, t)
	if err != nil {
		return err
	}
	res := providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}
	switch {
	case (obs.Present || obs.Invitation != "") && opRow.State == "INTENT":
		// An edge or invitation appeared out of band after preflight; we never wrote.
		return w.refuseAdoption(ctx, g, opRow, obs, "NOT_APPLIED")
	case obs.Present:
		// A write may have been sent before a crash or an error, or may never
		// have happened: only creation evidence bound to this op proves it.
		if !applied(opRow, obs) {
			return w.refuseAdoption(ctx, g, opRow, obs, "AMBIGUOUS")
		}
		res.Outcome = providers.OutcomeApplied
	case obs.Invitation != "":
		// A pending invitation our lost write may have issued. With evidence
		// bound to this op it is ours and recorded INVITED (tracked, expiring,
		// cancelled on rollback), never closed NOT_APPLIED; otherwise it may
		// be someone else's: held for review, and no write over it.
		if opRow.ID == uuid.Nil || obs.CreatedByOperation != opRow.ID {
			return w.refuseAdoption(ctx, g, opRow, obs, "AMBIGUOUS")
		}
		res = providers.OperationResult{Outcome: providers.OutcomeInvited, InvitationID: obs.Invitation}
	default:
		// Readback shows neither edge nor invitation. TF-001: the hard guard
		// runs again immediately before the write.
		gop, err := w.guardOp(ctx, g, t, req)
		if err != nil {
			return err
		}
		if _, gerr := w.Guard.Check(ctx, gop); gerr != nil {
			w.countGuardBlock(gerr)
			return w.block(ctx, g, guardReason(gerr), ptr(denyRecord("DENY", "DENY", guard.Snapshot{}, gerr, "GUARD_DENIED")),
				notApplied(opRow, gerr))
		}
		if t.Provider == domain.ProviderAWS {
			reason, err := w.awsBeforeApply(ctx, q, p, t, ent, req, opRow)
			if err != nil {
				return err
			}
			if reason != "" {
				cause := fmt.Errorf("jobs: APPLY recheck: %s", reason)
				return w.block(ctx, g, reason, ptr(denyRecord("DENY", "PASS", guard.Snapshot{}, nil, string(reason), "IAM_APPLY_RECHECK")),
					notApplied(opRow, cause))
			}
		}
		if t.Provider == domain.ProviderEKS {
			reason, err := w.eksBeforeApply(ctx, q, t, ent, req, opRow, obs)
			if err != nil {
				return err
			}
			if reason != "" {
				cause := fmt.Errorf("jobs: APPLY recheck: %s", reason)
				return w.block(ctx, g, reason, ptr(denyRecord("DENY", "PASS", guard.Snapshot{}, nil, string(reason), "EKS_APPLY_RECHECK")),
					notApplied(opRow, cause))
			}
		}
		if t.Provider == domain.ProviderGitHub {
			reason, err := w.githubBeforeApply(ctx, q, t, ent, req, opRow, obs)
			if err != nil {
				return err
			}
			if reason != "" {
				cause := fmt.Errorf("jobs: APPLY recheck: %s", reason)
				return w.block(ctx, g, reason, ptr(denyRecord("DENY", "PASS", guard.Snapshot{}, nil, string(reason), "GITHUB_APPLY_RECHECK")),
					joinExtra(notApplied(opRow, cause), githubBlockAlert(g, reason, "apply recheck")))
			}
		}
		if opRow.State == "INTENT" {
			if opRow, err = q.UpdateOperationState(ctx, db.UpdateOperationStateParams{ToState: "SENT", ID: opRow.ID,
				FromState: "INTENT"}); err != nil {
				return err
			}
		}
		if t.Provider == domain.ProviderGitHub {
			op.Precondition = obs // the recheck's readback: Apply writes only to the temp team proven ours (Codex P4 H4)
		}
		if res, err = p.Apply(ctx, op); err != nil {
			if errors.Is(err, ErrPermanent) {
				// A failed call may still have written (an invitation issued
				// before the error): NOT_APPLIED only on a readback showing
				// nothing, else the next step decides from that readback.
				after, ierr := p.Inspect(ctx, t)
				if ierr != nil {
					return ierr
				}
				if after.Present || after.Invitation != "" {
					return nil
				}
			}
			return w.providerFailure(ctx, g, err, joinExtra(notApplied(opRow, err), githubBlockAlert(g, domain.ReasonExternalPrerequisite, err.Error())))
		}
		if res.Outcome == providers.OutcomeNoopAlreadyPresent {
			// The provider had the edge before our write: not ours.
			if obs, err = p.Inspect(ctx, t); err != nil {
				return err
			}
			return w.refuseAdoption(ctx, g, opRow, obs, "AMBIGUOUS")
		}
	}
	return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
			return err
		}
		var reqID *string
		if res.ProviderRequestID != "" {
			reqID = &res.ProviderRequestID
		}
		if _, err := q.RecordOperationOutcome(ctx, db.RecordOperationOutcomeParams{Outcome: ptr(string(res.Outcome)),
			ProviderRequestID: reqID, ID: opRow.ID}); err != nil {
			return err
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

// refuseAdoption handles an edge LeaseGate cannot prove it created: the edge
// is recorded OBSERVED (never owned, never removable), the APPLY op is closed
// as opState, a drift event opens, and the grant is held AMBIGUOUS_OWNERSHIP
// with an alert for manual review. It is never ACTIVE and nothing is removed.
func (w *Worker) refuseAdoption(ctx context.Context, g db.Grant, opRow db.ProviderOperation, obs providers.ObservedState, opState string) error {
	cause := fmt.Errorf("jobs: edge %s present but not written by this grant's operation", g.EdgeKey)
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if obs.Present {
			if err := recordObserved(ctx, q, g, obs); err != nil {
				return err
			}
		} else if err := q.LockEdge(ctx, g.EdgeKey); err != nil {
			return err
		}
		msg := cause.Error()
		if _, err := q.UpdateOperationState(ctx, db.UpdateOperationStateParams{ToState: opState, LastError: &msg, ID: opRow.ID,
			FromState: opRow.State}); err != nil {
			return err
		}
		if err := q.InsertDriftEvent(ctx, db.InsertDriftEventParams{Provider: g.Provider, EdgeKey: g.EdgeKey,
			Kind: string(domain.ReasonAmbiguousOwnership), Expected: opRow.ExpectedPost, Observed: jsonb(obs.Attributes)}); err != nil {
			return err
		}
		// Never ACTIVE, so not a revoke: the at-risk alert (AlertAtRisk sees it and stays quiet).
		return w.setReason(ctx, q, g.ID, domain.ReasonAmbiguousOwnership, audit.TopicGrantAtRisk, cause)
	})
	if err != nil {
		return err
	}
	w.log().Error("edge ownership ambiguous; manual review required", "grant_id", g.ID)
	return river.JobCancel(cause)
}

func (w *Worker) inviteTTL() time.Duration {
	if w.InviteTTL > 0 {
		return w.InviteTTL
	}
	return 24 * time.Hour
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
	op, err := withInvitation(ctx, q, g, opRow, w.operation(opRow, providers.OpApply, t, ent, g))
	if err != nil {
		return err
	}
	// Past its deadline an invitation is expired whatever GitHub shows: the
	// reconciler rolls it back; acceptance is never recorded (Codex P4 M1).
	if i, err := q.GrantInvite(ctx, g.ID); err != nil || !w.now().Before(i.Deadline) {
		if err != nil {
			return err
		}
		return river.JobSnooze(w.verifyPoll())
	}
	v, err := p.VerifyApply(ctx, op)
	if err != nil {
		return err
	}
	if !v.Present || !v.MatchesExpected {
		return river.JobSnooze(w.verifyPoll())
	}
	if !applied(opRow, v.Observed) {
		// Present, but not proven to come from our invitation: an external
		// direct add of the same access is never adopted (SEC-003).
		return w.refuseAdoption(ctx, g, opRow, v.Observed, "AMBIGUOUS")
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
		var release func()
		opRow, release, err = w.claim(ctx, g, opRow)
		defer release()
		if err != nil {
			return err
		}
	}
	op, err := withInvitation(ctx, q, g, opRow, w.operation(opRow, providers.OpApply, t, ent, g))
	if err != nil {
		return err
	}
	v, err := p.VerifyApply(ctx, op)
	if err != nil {
		return err
	}
	if v.Present && v.MatchesExpected && !shared && !applied(opRow, v.Observed) {
		state := "AMBIGUOUS"
		if opRow.State == "INTENT" {
			state = "NOT_APPLIED"
		}
		return w.refuseAdoption(ctx, g, opRow, v.Observed, state)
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

// applied reports proof that op's own write created the observed edge, the
// only case in which it may be recorded as ours (SEC-003): op is CONFIRMED, or
// SENT with the recorded APPLIED outcome of its successful Apply, or SENT and
// the provider attributes the edge's creation to op. A SENT marker alone is
// not proof: it is persisted before the call. A recorded INVITED outcome only
// proves an invitation was issued, not that this edge came from accepting it,
// so it needs the provider's attribution to op too. Creation attributed to any
// other operation is proof against ownership whatever was recorded.
func applied(op db.ProviderOperation, obs providers.ObservedState) bool {
	byOp := op.ID != uuid.Nil && obs.CreatedByOperation == op.ID
	switch {
	case op.Kind != string(providers.OpApply), obs.CreatedByOperation != uuid.Nil && !byOp:
		return false
	case op.State == "CONFIRMED":
		return true
	case op.State != "SENT":
		return false
	case op.Outcome != nil && *op.Outcome == string(providers.OutcomeInvited):
		return byOp
	}
	return op.Outcome != nil || byOp
}

// recordOwned stores the verified broker-created edge, this grant's reference
// and confirms the APPLY operation. Callers pass a verified exact readback; an
// operation without proof of its write is refused here as well (SEC-003).
func recordOwned(ctx context.Context, q *db.Queries, g db.Grant, opRow db.ProviderOperation, v providers.Verification, now time.Time) error {
	if !applied(opRow, v.Observed) || !v.Present || !v.MatchesExpected {
		return fmt.Errorf("jobs: refusing to own edge %s: operation %s, verified %t: %w", g.EdgeKey, opRow.State,
			v.Present && v.MatchesExpected, domain.ErrConcurrentStateChanged)
	}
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
