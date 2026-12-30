package guard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Override names recorded in the audit trail when an admin force revoke
// (rc.6) proceeds past a check the normal revocation path would deny.
const (
	// OverrideEvidence: the fresh eligibility evidence requirement (stale,
	// unselected, EXCLUDED or undiscovered parent evidence).
	OverrideEvidence = "eligibility_evidence"
	// OverrideProtectTag: a protect tag on a parent (or on an EKS access entry
	// or GitHub repository at readback). The apply-time guard refused protected
	// targets, so a tag present now was added after the grant was applied.
	OverrideProtectTag = "protect_tag_after_apply"
	// OverrideNotRemovable: the assignment is AMBIGUOUS or has an open drift
	// event; the caller still requires a live readback equal to the recorded
	// post-state before removing anything.
	OverrideNotRemovable = "edge_not_removable"
)

// Forced is what AuthorizeForcedRevocation let through: the override names
// (fixed order: evidence, protect tag, not removable) and the joined findings
// for the audit record. Zero means the normal path would have allowed it.
type Forced struct {
	Overrides []string
	Findings  error
}

// AuthorizeForcedRevocation is the admin force-revoke path (rc.6). Like
// AuthorizeOwnedRevocation it takes the canonical parents from the Store and
// requires a broker-created edge record; unlike it, parent evidence an
// operator may override (stale or unselected evidence, a protect tag added
// after the grant was applied) and a non-removable (ambiguous or drifted)
// edge are reported in Forced instead of denied. The caller must still prove
// the edge is LeaseGate's with a live readback equal to the recorded
// post-state before removing anything, and never removes more than that edge.
//
// err is a refusal: invalid input, unknown or mismatched parents, a store read
// failure, or no broker-created edge record (never LeaseGate's to remove).
func (g *Guard) AuthorizeForcedRevocation(ctx context.Context, resourceKeys []string, edgeKey string) (Forced, error) {
	if g == nil {
		return Forced{}, fmt.Errorf("%w: guard not configured", ErrInvalidOperation)
	}
	if edgeKey == "" || len(resourceKeys) == 0 || slices.Contains(resourceKeys, "") {
		return Forced{}, fmt.Errorf("%w: edge key and resource keys required", ErrInvalidOperation)
	}
	parents, ok, err := g.store.EdgeParents(ctx, edgeKey)
	switch {
	case err != nil:
		return Forced{}, fmt.Errorf("%w: parents of %q: %w", ErrOwnershipUnknown, edgeKey, err)
	case !ok || len(parents) == 0 || slices.Contains(parents, ""):
		return Forced{}, fmt.Errorf("%w: no canonical parent keys for %q", ErrOwnershipUnknown, edgeKey)
	case !slices.Equal(sortedSet(parents), sortedSet(resourceKeys)):
		return Forced{}, fmt.Errorf("%w: got %q, %q has %q", ErrScopeMismatch, resourceKeys, edgeKey, sortedSet(parents))
	}
	rec, ok, err := g.store.Edge(ctx, edgeKey)
	switch {
	case err != nil:
		return Forced{}, fmt.Errorf("%w: edge %q: %w", ErrOwnershipUnknown, edgeKey, err)
	case !ok || !rec.BrokerCreated:
		return Forced{}, fmt.Errorf("%w: %q has no broker-created ownership record", ErrUnsafeRevocation, edgeKey)
	}
	now := g.now()
	var evidence, protected bool
	var findings []error
	for _, k := range sortedSet(slices.Concat(parents, []string{edgeKey})) {
		e, ok, err := g.store.TerraformEvidence(ctx, k)
		switch {
		case errors.Is(err, ErrEvidenceStale): // a store-side row TTL elapsed
			evidence, findings = true, append(findings, fmt.Errorf("%q: %w", k, err))
		case err != nil: // a read failure is retried, never overridden
			return Forced{}, fmt.Errorf("%w: %q: %w", ErrOwnershipUnknown, k, err)
		case !ok:
			evidence, findings = true, append(findings, fmt.Errorf("%w: %q: no evidence", ErrOwnershipUnknown, k))
		case e.Status == ProtectedTerraform:
			protected, findings = true, append(findings, fmt.Errorf("%w: %q", ErrProtectedTerraform, k))
		case e.Status != ConfirmedNonTerraform:
			evidence, findings = true, append(findings, fmt.Errorf("%w: %q: status %q", ErrOwnershipUnknown, k, e.Status))
		case e.VerifiedAt.After(now) || now.Sub(e.VerifiedAt) > g.ttl:
			evidence, findings = true, append(findings, fmt.Errorf("%w: %q verified %s", ErrEvidenceStale, k, e.VerifiedAt.Format(time.RFC3339)))
		}
	}
	var f Forced
	if evidence {
		f.Overrides = append(f.Overrides, OverrideEvidence)
	}
	if protected {
		f.Overrides = append(f.Overrides, OverrideProtectTag)
	}
	if !rec.Removable {
		f.Overrides = append(f.Overrides, OverrideNotRemovable)
		findings = append(findings, fmt.Errorf("%w: %q is ambiguous or has open drift", ErrUnsafeRevocation, edgeKey))
	}
	f.Findings = errors.Join(findings...)
	return f, nil
}
