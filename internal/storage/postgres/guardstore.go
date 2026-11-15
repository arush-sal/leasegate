package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// GuardStore implements guard.Store over discovery and admin-selection
// evidence (ADR-0012; no Terraform state is read). For a resource key:
//
//   - tag_protected => PROTECTED_TF (wins over any selection);
//   - else admin_selection MANAGEABLE => CONFIRMED_NON_TF, VerifiedAt =
//     observed_at (the guard TTL makes a stale observation fail);
//   - else (never discovered, unselected, EXCLUDED) => UNKNOWN.
//
// An edge key is never tagged or selected: its class is the worst over its
// canonical parents and VerifiedAt is the oldest parent observation. The
// guard enum names are kept; they now mean protected / eligible / unknown.
type GuardStore struct{ Q *db.Queries }

var _ guard.Store = GuardStore{}

// NewGuardStore returns a GuardStore reading through q (pool or tx).
func NewGuardStore(q *db.Queries) GuardStore { return GuardStore{Q: q} }

// TerraformEvidence implements guard.Store.
func (s GuardStore) TerraformEvidence(ctx context.Context, key string) (guard.Evidence, bool, error) {
	kind, err := s.Q.ResourceKind(ctx, key)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return guard.Evidence{}, false, nil
	case err != nil:
		return guard.Evidence{}, false, err
	case kind != "edge":
		return s.resource(ctx, key)
	}
	parents, ok, err := s.EdgeParents(ctx, key)
	if err != nil || !ok {
		return guard.Evidence{}, false, err
	}
	out := guard.Evidence{Status: guard.ConfirmedNonTerraform}
	h := sha256.New()
	for _, p := range parents {
		e, ok, err := s.resource(ctx, p)
		if err != nil {
			return guard.Evidence{}, false, err
		}
		if !ok {
			e.Status = guard.Unknown
		}
		out.Status = worse(out.Status, e.Status)
		if out.VerifiedAt.IsZero() || e.VerifiedAt.Before(out.VerifiedAt) {
			out.VerifiedAt = e.VerifiedAt
		}
		fmt.Fprintf(h, "%s %s %s\n", p, e.Status, e.Digest)
	}
	out.Digest = fmt.Sprintf("sha256:%x", h.Sum(nil))
	return out, true, nil
}

// errRowTTL is returned (wrapping guard.ErrEvidenceStale) when a
// row's own ttl_seconds, shorter than the guard TTL, has elapsed.
var errRowTTL = fmt.Errorf("%w: protected_resources ttl_seconds elapsed", guard.ErrEvidenceStale)

func (s GuardStore) resource(ctx context.Context, key string) (guard.Evidence, bool, error) {
	r, err := s.Q.OwnershipEvidence(ctx, key)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return guard.Evidence{}, false, nil
	case err != nil:
		return guard.Evidence{}, false, err
	}
	e := guard.Evidence{Status: guard.Unknown, VerifiedAt: r.ObservedAt, Digest: r.EvidenceDigest}
	switch {
	case r.TagProtected:
		e.Status = guard.ProtectedTerraform
	case r.AdminSelection != nil && *r.AdminSelection == "MANAGEABLE":
		if time.Since(r.ObservedAt) > time.Duration(r.TtlSeconds)*time.Second {
			return guard.Evidence{}, false, fmt.Errorf("%w: %q observed %s", errRowTTL, key, r.ObservedAt.Format(time.RFC3339))
		}
		e.Status = guard.ConfirmedNonTerraform
	}
	return e, true, nil
}

func rank(s guard.TerraformStatus) int {
	switch s {
	case guard.ProtectedTerraform:
		return 2
	case guard.ConfirmedNonTerraform:
		return 0
	}
	return 1
}

func worse(a, b guard.TerraformStatus) guard.TerraformStatus {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// Edge implements guard.Store from the live provider_assignments row:
// Removable only for a broker-owned PRESENT_VERIFIED/REVOKING edge with no
// OPEN drift event; Shareable only when it is also PRESENT_VERIFIED.
func (s GuardStore) Edge(ctx context.Context, edgeKey string) (guard.Edge, bool, error) {
	r, err := s.Q.GuardEdge(ctx, edgeKey)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return guard.Edge{}, false, nil
	case err != nil:
		return guard.Edge{}, false, err
	}
	removable := r.BrokerCreated && r.Removable && !r.OpenDrift && (r.State == "PRESENT_VERIFIED" || r.State == "REVOKING")
	return guard.Edge{BrokerCreated: r.BrokerCreated, Removable: removable, Shareable: removable && r.State == "PRESENT_VERIFIED"}, true, nil
}

// EdgeParents implements guard.Store from resources(kind=edge).parent_keys.
func (s GuardStore) EdgeParents(ctx context.Context, edgeKey string) ([]string, bool, error) {
	p, err := s.Q.EdgeParents(ctx, edgeKey)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	return p, len(p) > 0, nil
}
