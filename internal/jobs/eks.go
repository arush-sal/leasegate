package jobs

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// EKS worker hooks (Phase 3, ADR-0017). An association's canonical parents
// are the cluster and the IAM user (guard); the access entry is not a parent
// because the broker may create it, so eksCheck re-checks a present entry
// before every write.

// entryCleaner is the eks adapter's entry cleanup (eks.Provider.CleanupEntry).
type entryCleaner interface {
	CleanupEntry(ctx context.Context, t providers.Target, creatorOp uuid.UUID) (bool, error)
}

// eksTarget completes an eks target: parents from the key, and the principal
// is the beneficiary's mapped IAM unique ID for the key's IAM user (ID-003),
// "" without a mapping (the adapter then refuses every write).
func eksTarget(ctx context.Context, q *db.Queries, req db.Request, t *providers.Target) error {
	e, err := eks.ParseEdgeKey(t.EdgeKey)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPermanent, err)
	}
	if len(t.ResourceKeys) == 0 {
		t.ResourceKeys = e.ParentKeys()
	}
	return mappedPrincipal(ctx, q, req, e.PrincipalKey(), t)
}

// eksPrepare runs before the guard at preflight: the mapping must be active
// now, and the association gets its resources row so the guard sees its parents.
func (w *Worker) eksPrepare(ctx context.Context, q *db.Queries, req db.Request, t providers.Target) (domain.ReasonCode, error) {
	e, _ := eks.ParseEdgeKey(t.EdgeKey) // parsed by eksTarget
	if reason, err := mappingActive(ctx, q, req, e.PrincipalKey(), t.PrincipalID); reason != "" || err != nil {
		return reason, err
	}
	return "", q.EnsureEdgeResource(ctx, db.EnsureEdgeResourceParams{Provider: string(domain.ProviderEKS), Key: t.EdgeKey,
		ParentKeys: t.ResourceKeys})
}

// eksCheck is the EKS-specific gate on a readback obs, run at preflight and
// again immediately before every APPLY write:
//   - the cluster is still approved and its allowlist (eks_config) still allows
//     the exact policy ARN and scope (EKS-001);
//   - a present association with a different scope is SCOPE_CONFLICT, never
//     ALREADY_HAS_ACCESS and never written over (T-10, K6b);
//   - when a write would happen (association absent), a present entry must be
//     eligible: one we created (owner tag naming one of our EKS APPLY
//     operations) not protect-tagged or EXCLUDED, or else discovered,
//     admin-selected MANAGEABLE, untagged and fresh (TF-001, ADR-0012).
func (w *Worker) eksCheck(ctx context.Context, q *db.Queries, t providers.Target, ent domain.Entitlement,
	obs providers.ObservedState) (domain.ReasonCode, error) {
	e, err := eks.ParseEdgeKey(t.EdgeKey)
	if err != nil {
		return domain.ReasonExternalPrerequisite, nil
	}
	want, err := eks.ScopeOf(ent)
	if err != nil {
		return domain.ReasonScopeConflict, nil
	}
	raw, err := q.EKSClusterConfig(ctx, e.ClusterKey())
	switch {
	case noRows(err):
		return domain.ReasonScopeConflict, nil // deregistered
	case err != nil:
		return "", err
	}
	var cfg eks.ClusterConfig
	if json.Unmarshal(raw, &cfg) != nil || !cfg.Allows(e.PolicyARN, want) {
		return domain.ReasonScopeConflict, nil
	}
	if obs.Present {
		if live, ok := eks.ObservedScope(obs.Attributes); !ok || !live.Equal(want) {
			return domain.ReasonScopeConflict, nil
		}
		return "", nil // same scope: shared or ALREADY_HAS_ACCESS; no write
	}
	if obs.Attributes[eks.AttrEntryPresent] != "true" {
		return "", nil
	}
	ours := false
	if id, err := uuid.Parse(obs.Attributes[eks.AttrEntryOperation]); err == nil && obs.Attributes[eks.AttrEntryBrokerCreated] == "true" {
		if ours, err = q.EKSApplyOperation(ctx, db.EKSApplyOperationParams{ID: id, Prefix: e.EntryKey() + "/assoc/"}); err != nil {
			return "", err
		}
	}
	r, err := q.OwnershipEvidence(ctx, e.EntryKey())
	switch {
	case noRows(err) && ours:
		return "", nil // our fresh entry, not discovered yet
	case noRows(err):
		return domain.ReasonOwnershipUnknown, nil
	case err != nil:
		return "", err
	case r.TagProtected:
		return domain.ReasonProtectedTerraform, nil
	case r.AdminSelection != nil && *r.AdminSelection == "EXCLUDED":
		return domain.ReasonOwnershipUnknown, nil
	case ours:
		return "", nil
	case r.AdminSelection == nil || *r.AdminSelection != "MANAGEABLE":
		return domain.ReasonOwnershipUnknown, nil
	case w.now().Sub(r.ObservedAt) > time.Duration(r.TtlSeconds)*time.Second || r.ObservedAt.After(w.now()):
		return domain.ReasonEvidenceStale, nil
	}
	return "", nil
}

// eksBeforeApply re-checks, immediately before every APPLY write (retries
// too), the mapping and principal recorded on the operation and eksCheck.
func (w *Worker) eksBeforeApply(ctx context.Context, q *db.Queries, t providers.Target, ent domain.Entitlement, req db.Request,
	opRow db.ProviderOperation, obs providers.ObservedState) (domain.ReasonCode, error) {
	principal, err := postPrincipal(opRow)
	if err != nil {
		return "", err
	}
	e, _ := eks.ParseEdgeKey(t.EdgeKey)
	if principal != t.PrincipalID {
		return domain.ReasonExternalPrerequisite, nil
	}
	if reason, err := mappingActive(ctx, q, req, e.PrincipalKey(), principal); reason != "" || err != nil {
		return reason, err
	}
	return w.eksCheck(ctx, q, t, ent, obs)
}

// eksEntryProtected guards the access entry on the revocation side: once
// discovered, a protect tag or an admin EXCLUDED selection forbids removing
// associations from it or deleting it.
func eksEntryProtected(ctx context.Context, q *db.Queries, edgeKey string) (denied, err error) {
	e, err := eks.ParseEdgeKey(edgeKey)
	if err != nil {
		return nil, nil
	}
	key := e.EntryKey()
	r, err := q.OwnershipEvidence(ctx, key)
	switch {
	case noRows(err):
	case err != nil:
		return nil, err
	case r.TagProtected:
		return fmt.Errorf("%w: access entry %q carries the protect tag", guard.ErrProtectedTerraform, key), nil
	case r.AdminSelection != nil && *r.AdminSelection == "EXCLUDED":
		return fmt.Errorf("%w: access entry %q is admin-excluded", guard.ErrOwnershipUnknown, key), nil
	}
	return nil, nil
}

// eksCleanup runs after a grant reached REVOKED: it deletes the access entry
// only when one of our EKS APPLY operations created it (its operation tag),
// no other grant or live assignment depends on an association under it
// (refcount), the cluster and principal evidence is fresh and unprotected,
// the entry is not protected, and the adapter sees no association at all.
// Best effort and never gating REVOKED: a kept entry grants no access policy
// and Reconcile reports it (EKS_ENTRY_RETAINED). Every deletion is audited.
func (w *Worker) eksCleanup(ctx context.Context, g db.Grant, p providers.Provider, t providers.Target) {
	c, ok := p.(entryCleaner)
	if !ok || t.Provider != domain.ProviderEKS {
		return
	}
	deleted, err := w.eksCleanupEntry(ctx, g, c, p, t)
	if err != nil {
		w.log().Warn("eks entry cleanup skipped", "grant_id", g.ID, "error", err)
		return
	}
	if !deleted {
		return
	}
	e, _ := eks.ParseEdgeKey(g.EdgeKey)
	err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		cur, err := q.GetGrantForUpdate(ctx, g.ID)
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, q, audit.Event{EntityType: "grant", EntityID: g.ID, Action: "grant.eks_entry_deleted",
			ActorKind: domain.ActorWorker, Origin: audit.OriginWorker, Before: viewOf(cur),
			After: map[string]any{"entry_key": e.EntryKey(), "deleted": true}, CorrelationID: g.ID.String(), OccurredAt: w.now()})
		return err
	})
	if err != nil {
		w.log().Error("eks entry deleted but not audited", "grant_id", g.ID, "error", err)
	}
}

func (w *Worker) eksCleanupEntry(ctx context.Context, g db.Grant, c entryCleaner, p providers.Provider, t providers.Target) (bool, error) {
	q := w.q()
	e, err := eks.ParseEdgeKey(g.EdgeKey)
	if err != nil {
		return false, err
	}
	prefix := e.EntryKey() + "/assoc/"
	if inUse, err := q.EKSEntryInUse(ctx, db.EKSEntryInUseParams{Prefix: prefix, GrantID: g.ID}); err != nil || inUse {
		return false, err
	}
	// TF-001: fresh, unprotected cluster and principal evidence (the narrow
	// no-edge path: nothing of the association is touched), then the entry.
	if gerr := w.Guard.AuthorizeInvitationCancel(ctx, t.ResourceKeys, g.EdgeKey); gerr != nil {
		return false, gerr
	}
	if denied, err := eksEntryProtected(ctx, q, g.EdgeKey); denied != nil || err != nil {
		if denied != nil {
			return false, denied
		}
		return false, err
	}
	obs, err := p.Inspect(ctx, t)
	if err != nil || obs.Attributes[eks.AttrEntryPresent] != "true" || obs.Attributes[eks.AttrEntryBrokerCreated] != "true" {
		return false, err
	}
	id, err := uuid.Parse(obs.Attributes[eks.AttrEntryOperation])
	if err != nil {
		return false, nil
	}
	if ours, err := q.EKSApplyOperation(ctx, db.EKSApplyOperationParams{ID: id, Prefix: prefix}); err != nil || !ours {
		return false, err
	}
	return c.CleanupEntry(ctx, t, id)
}

// eksDrift reads back every verified broker-owned association on the
// cluster scope and reports one whose scope changed or that went missing.
// Read-only: nothing is restored or removed.
func (w *Worker) eksDrift(ctx context.Context, p providers.Provider, scopeKey string) ([]providers.Difference, error) {
	rows, err := w.q().EKSOwnedAssignments(ctx, scopeKey+"/entry/")
	if err != nil {
		return nil, err
	}
	var out []providers.Difference
	for _, r := range rows {
		obs, err := p.Inspect(ctx, providers.Target{Provider: domain.ProviderEKS, EdgeKey: r.EdgeKey})
		switch {
		case errors.Is(err, ErrPermanent):
			continue // e.g. access mode switched: Reconcile reports the cluster
		case err != nil:
			return out, err
		}
		if r.PostStateHash != nil && obs.Hash == *r.PostStateHash {
			continue
		}
		kind := eks.DriftAssociationChanged
		if !obs.Present {
			kind = eks.DriftAssociationLost
		}
		var exp map[string]string
		_ = json.Unmarshal(r.PostState, &exp) // recorded by us; empty on error
		out = append(out, providers.Difference{EdgeKey: r.EdgeKey, Kind: kind, Observed: obs,
			Expected: providers.ObservedState{Present: true, Attributes: exp}})
	}
	return out, nil
}
