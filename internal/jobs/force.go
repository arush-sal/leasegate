package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Admin force revoke (rc.6). A force job runs the normal revoke path under
// the same operation claim and edge lock, so it never double-runs with River's
// own retry of a revoke job. It overrides only what an operator may override:
// the fresh eligibility evidence requirement and a protect tag added after
// the grant was applied (guard.Override*). It still removes only an edge with
// a LeaseGate ownership record whose live readback equals the verified
// post-state, only LeaseGate's delta (this grant's reference on a shared edge,
// the association on an IaC-owned EKS access entry), and refuses anything
// else with a Refused* code, holding the grant with no provider write.

// Force refusal codes (audit grant.force_revoke.refused payload "code").
const (
	// RefusedNotOwned: no broker-created ownership record for the present
	// edge (pre-existing, IaC-owned or created outside LeaseGate).
	RefusedNotOwned = "NOT_LEASEGATE_OWNED"
	// RefusedReadbackMismatch: the live readback differs from the post-state
	// LeaseGate verified; removing it would remove someone else's change.
	RefusedReadbackMismatch = "READBACK_MISMATCH"
	// RefusedDeltaUnsupported: the provider cannot remove only LeaseGate's
	// delta (an AWS broker policy that carries the protect tag or is
	// admin-excluded would be deleted with the edge).
	RefusedDeltaUnsupported = "DELTA_REMOVAL_UNSUPPORTED"
	// RefusedScope: the edge's canonical parents are unknown or differ.
	RefusedScope = "SCOPE_UNVERIFIED"
	// RefusedOwnershipUnproven: a provider-side ownership check failed at
	// readback (GitHub temp team not ours or IdP synced, org or cluster no
	// longer an approved scope).
	RefusedOwnershipUnproven = "OWNERSHIP_UNPROVEN"
)

const (
	actionForce        = "grant.force_revoke"
	actionForceRefused = "grant.force_revoke.refused"
)

// force is an admin force revoke in progress: who asked and why.
type force struct {
	operator uuid.UUID
	reason   string
}

// forced collects the overrides a force revoke applied (guard.Override*
// names) and their findings for the audit record.
type forced struct {
	overrides []string
	findings  []error
}

func (fv *forced) add(name string, finding error) {
	if !slices.Contains(fv.overrides, name) {
		fv.overrides = append(fv.overrides, name)
	}
	if finding != nil {
		fv.findings = append(fv.findings, finding)
	}
}

// addGuard records a guard-style denial the force path overrides.
func (fv *forced) addGuard(gerr error) {
	if errors.Is(gerr, guard.ErrProtectedTerraform) {
		fv.add(guard.OverrideProtectTag, gerr)
	}
	if errors.Is(gerr, guard.ErrEvidenceStale) || errors.Is(gerr, guard.ErrOwnershipUnknown) {
		fv.add(guard.OverrideEvidence, gerr)
	}
}

func (fv forced) names() []string {
	out := slices.Clone(fv.overrides)
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	return out
}

func forcedOf(gerr error) forced {
	var fv forced
	fv.addGuard(gerr)
	return fv
}

// forceChecks replaces the owned-revocation guard and the provider ownership
// checks before readback. It returns what was overridden, or the refusal
// (a JobCancel after the grant was held and the refusal audited).
func (w *Worker) forceChecks(ctx context.Context, g db.Grant, t providers.Target, f *force) (forced, error) {
	fr, err := w.Guard.AuthorizeForcedRevocation(ctx, t.ResourceKeys, g.EdgeKey)
	if err != nil {
		code, reason := RefusedScope, domain.ReasonRevokeGuardDenied
		if errors.Is(err, guard.ErrUnsafeRevocation) {
			code, reason = RefusedNotOwned, domain.ReasonAmbiguousOwnership
		}
		return forced{}, w.forceRefused(ctx, g, f, code, reason, err)
	}
	fv := forced{overrides: fr.Overrides}
	if fr.Findings != nil {
		fv.findings = append(fv.findings, fr.Findings)
	}
	switch t.Provider {
	case domain.ProviderAWS:
		denied, err := awsBrokerPolicyProtected(ctx, w.q(), t)
		if err != nil {
			return forced{}, err
		}
		if denied != nil {
			return forced{}, w.forceRefused(ctx, g, f, RefusedDeltaUnsupported, domain.ReasonRevokeGuardDenied,
				fmt.Errorf("%w; removing this edge would also delete that policy, so remove the attachment manually", denied))
		}
	case domain.ProviderEKS:
		// Only our association is removed; a protected or excluded access entry
		// is never deleted (eksCleanup re-checks it), so this is overridable.
		denied, err := eksEntryProtected(ctx, w.q(), g.EdgeKey)
		if err != nil {
			return forced{}, err
		}
		if denied != nil {
			fv.addGuard(denied)
		}
	}
	return fv, nil
}

// forceFresh handles a denial from a fresh-readback protect check (EKS, GitHub):
// without force it holds as before; with force a protect tag is overridden and
// any other finding (an ownership check) refuses.
func (w *Worker) forceFresh(ctx context.Context, g db.Grant, f *force, fv *forced, gerr error) error {
	switch {
	case f == nil:
		return w.holdGuard(ctx, g, gerr)
	case errors.Is(gerr, guard.ErrProtectedTerraform):
		fv.add(guard.OverrideProtectTag, gerr)
		return nil
	}
	return w.forceRefused(ctx, g, f, RefusedOwnershipUnproven, domain.ReasonRevokeGuardDenied, gerr)
}

// forceProceed records the force decision on g (reason ADMIN_REVOKED, audit
// with the overrides applied) once the edge is proven ours, and returns the
// updated grant. The caller holds the operation claim.
func (w *Worker) forceProceed(ctx context.Context, g db.Grant, f *force, fv forced, present bool) (db.Grant, error) {
	var ng db.Grant
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		cur, err := q.GetGrantForUpdate(ctx, g.ID)
		if err != nil {
			return err
		}
		if cur.State != g.State || cur.Version != g.Version {
			return fmt.Errorf("jobs: grant %s moved to %s v%d during force revoke: %w", g.ID, cur.State, cur.Version,
				domain.ErrConcurrentStateChanged)
		}
		r := string(domain.ReasonAdminRevoked)
		if ng, err = q.SetGrantReason(ctx, db.SetGrantReasonParams{ReasonCode: &r, ID: g.ID, Version: cur.Version}); err != nil {
			return err
		}
		outcome := "removing"
		if !present {
			outcome = "already_absent"
		}
		return w.forceAudit(ctx, q, g, ng, f, actionForce, map[string]any{"outcome": outcome, "overrides": fv.names(),
			"findings": joined(fv.findings)})
	})
	return ng, err
}

// forceRefused holds g with reason (no provider write), audits the refusal
// with its code and cancels the job: the operator decides what happens next.
func (w *Worker) forceRefused(ctx context.Context, g db.Grant, f *force, code string, reason domain.ReasonCode, cause error) error {
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := w.forceAudit(ctx, q, g, g, f, actionForceRefused, map[string]any{"code": code, "detail": cause.Error(),
			"overrides": []string{}}); err != nil {
			return err
		}
		return w.setReason(ctx, q, g.ID, reason, audit.TopicRevokeOverdue, cause)
	})
	if err != nil {
		return err
	}
	w.log().Warn("force revoke refused", "grant_id", g.ID, "code", code, "error", cause)
	return river.JobCancel(fmt.Errorf("force revoke refused (%s): %w", code, cause))
}

// forceAudit appends a force event on g's chain, attributed to the operator
// (actor kind admin, origin worker): prior state and reason, the operator and
// their reason, plus extra.
func (w *Worker) forceAudit(ctx context.Context, q *db.Queries, prior, cur db.Grant, f *force, action string, extra map[string]any) error {
	locked, err := q.GetGrantForUpdate(ctx, cur.ID)
	if err != nil {
		return err
	}
	after := map[string]any{"state": locked.State, "version": locked.Version, "reason_code": locked.ReasonCode,
		"operator_id": f.operator, "prior_state": prior.State, "prior_reason": prior.ReasonCode, "edge_key": prior.EdgeKey}
	maps.Copy(after, extra)
	_, err = audit.Append(ctx, q, audit.Event{EntityType: "grant", EntityID: cur.ID, Action: action, ActorID: &f.operator,
		ActorKind: domain.ActorAdmin, Origin: audit.OriginWorker, Before: viewOf(locked), After: after,
		CorrelationID: cur.ID.String(), Reason: f.reason, OccurredAt: w.now()})
	return err
}

func joined(errs []error) string {
	if err := errors.Join(errs...); err != nil {
		return err.Error()
	}
	return ""
}
