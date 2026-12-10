// Package guard holds LeaseGate's hard safety checks (spec 7.5, TF-001, OPA-003).
//
// It deliberately does not import OPA: an OPA allow is necessary but never
// sufficient, and these checks must hold even if the policy says allow-all.
// Ownership is always read from the server-side Store, never from the caller.
package guard

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// TerraformStatus is the ownership classification of a resource or edge key.
type TerraformStatus string

// Classifications from docs/terraform-ownership.md section 2.
const (
	ProtectedTerraform    TerraformStatus = "PROTECTED_TF"
	ConfirmedNonTerraform TerraformStatus = "CONFIRMED_NON_TF"
	Unknown               TerraformStatus = "UNKNOWN"
)

// EdgeState describes the broker's relation to the target edge.
type EdgeState string

// Edge states reported to policy input.
const (
	EdgeAbsent      EdgeState = "ABSENT"       // no record of the edge
	EdgeBrokerOwned EdgeState = "BROKER_OWNED" // proven absent before a broker write
	EdgeObserved    EdgeState = "OBSERVED"     // preexisting, never owned, never removed
	// EdgeBrokerOwnedVerified is reported only for a share (Operation.Share):
	// a broker-owned PRESENT_VERIFIED removable assignment with no open drift.
	EdgeBrokerOwnedVerified EdgeState = "BROKER_OWNED_VERIFIED"
)

// EmergencyMaxDuration is the hard emergency cap; not configurable (spec 7.1).
const EmergencyMaxDuration = time.Hour

// MaxEvidenceTTL bounds the configurable freshness TTL (raise only by ADR).
const MaxEvidenceTTL = 24 * time.Hour

// Typed guard failures. Every failure is a deny.
var (
	ErrProtectedTerraform = errors.New("guard: target or edge is Terraform-managed")
	ErrOwnershipUnknown   = errors.New("guard: Terraform ownership unknown or missing")
	ErrEvidenceStale      = errors.New("guard: ownership evidence is stale; refresh required")
	ErrEmergencyCap       = errors.New("guard: emergency duration exceeds 3600 seconds")
	ErrEmergencyDailyCap  = errors.New("guard: emergency grant count for the beneficiary reached the daily cap")
	ErrReasonRequired     = errors.New("guard: reason required")
	ErrUnsafeRevocation   = errors.New("guard: edge is not a proven broker-owned removable edge")
	ErrInvalidOperation   = errors.New("guard: invalid operation")
	ErrEdgeExists         = errors.New("guard: target edge already exists; a write would modify it")
	ErrAdminRequired      = errors.New("guard: server-verified admin role required")
	ErrScopeMismatch      = errors.New("guard: resource keys do not match the edge's canonical parents")
)

// Evidence is one Terraform ownership record for a canonical key.
type Evidence struct {
	Status     TerraformStatus
	VerifiedAt time.Time
	Digest     string
}

// Edge is the broker ownership record for an edge key.
type Edge struct {
	BrokerCreated bool // absent-before-write proven and verified after write
	Removable     bool // provider can remove exactly this edge; no ambiguity trigger open
	Shareable     bool // broker-owned, PRESENT_VERIFIED, removable, no open drift: another grant may reference it
}

// Store is the server-side ownership registry. ok=false means no record.
// EdgeParents returns the canonical parent resource keys of an edge key
// (docs/terraform-ownership.md section 3), known even before the edge exists;
// ok=false means the edge is unknown.
type Store interface {
	TerraformEvidence(ctx context.Context, key string) (e Evidence, ok bool, err error)
	Edge(ctx context.Context, edgeKey string) (e Edge, ok bool, err error)
	EdgeParents(ctx context.Context, edgeKey string) (keys []string, ok bool, err error)
}

// Operation is a proposed provider mutation. It carries keys only; ownership
// is never accepted from the caller (T-31).
type Operation struct {
	ResourceKeys []string // caller's parent keys; must equal Store.EdgeParents as a set
	EdgeKey      string
	Destructive  bool // admin revoke via Check; owned expiry via AuthorizeOwnedRevocation
	// Share adds a grant reference to an existing verified broker-owned
	// assignment with no provider write (T-05). It never permits a write.
	Share     bool
	Emergency bool
	Admin     bool          // actor holds a server-verified admin role; never from policy output
	Duration  time.Duration // grant length; ignored for destructive ops
	Reason    string        // required for emergency and admin revoke
}

// Snapshot is the trusted ownership view the guard used. Callers feed it to
// policy input so OPA and the guard see the same facts.
type Snapshot struct {
	ResourceKeys   []string        // sorted canonical parents from the Store; nil if unknown
	Terraform      TerraformStatus // worst status over all keys; stale reads as UNKNOWN
	Edge           EdgeState
	EvidenceDigest string // sha256 over sorted "key status digest" lines
}

// Guard enforces hard checks against a Store.
type Guard struct {
	store Store
	ttl   time.Duration
	now   func() time.Time
}

// New returns a Guard. ttl must be in (0, MaxEvidenceTTL]; now defaults to time.Now.
func New(store Store, ttl time.Duration, now func() time.Time) (*Guard, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidOperation)
	}
	if ttl <= 0 || ttl > MaxEvidenceTTL {
		return nil, fmt.Errorf("%w: evidence ttl %v outside (0, %v]", ErrInvalidOperation, ttl, MaxEvidenceTTL)
	}
	if now == nil {
		now = time.Now
	}
	return &Guard{store: store, ttl: ttl, now: now}, nil
}

// Check runs every hard guard for op. A nil error is the only allow. The
// returned Snapshot is filled as far as the store could be read.
//
// Terraform evidence is checked for the union of the Store's canonical parents,
// op.ResourceKeys and op.EdgeKey; supplied keys that differ from the canonical
// parents are ErrScopeMismatch, and an edge without parents is ErrOwnershipUnknown.
//
// Grants (Destructive false) are only allowed onto an absent edge: any write
// onto an existing edge is a provider upsert (GH-011, EKS K6b) and is refused.
// A share (op.Share) is the one exception and writes nothing: it requires a
// Shareable broker-owned edge, reported as EdgeBrokerOwnedVerified.
// Emergency grants and destructive ops need op.Admin and a non-blank reason;
// the owned-expiry path is AuthorizeOwnedRevocation, not Check.
func (g *Guard) Check(ctx context.Context, op Operation) (Snapshot, error) {
	return g.check(ctx, op, pathCheck)
}

// AuthorizeOwnedRevocation is the narrow expiry path that runs without OPA
// (T-24). It needs no admin or reason, but still requires fresh
// CONFIRMED_NON_TF evidence and a proven broker-owned removable edge; it never
// removes a PROTECTED_TF edge.
func (g *Guard) AuthorizeOwnedRevocation(ctx context.Context, resourceKeys []string, edgeKey string) error {
	_, err := g.check(ctx, Operation{ResourceKeys: resourceKeys, EdgeKey: edgeKey, Destructive: true}, pathOwnedRevoke)
	return err
}

// AuthorizeInvitationCancel is the narrow rollback path that withdraws a
// pending invitation LeaseGate created (T-13/T-14), without OPA, admin or
// reason. No edge exists yet, so no edge record is required; the caller proves
// the invitation is its own (the APPLY's recorded INVITED outcome). It still
// requires fresh CONFIRMED_NON_TF evidence and never touches a protected target.
func (g *Guard) AuthorizeInvitationCancel(ctx context.Context, resourceKeys []string, edgeKey string) error {
	_, err := g.check(ctx, Operation{ResourceKeys: resourceKeys, EdgeKey: edgeKey, Destructive: true}, pathInviteCancel)
	return err
}

// checkPath selects which narrow path check runs for.
type checkPath int

const (
	pathCheck        checkPath = iota // Check: grants and admin revokes
	pathOwnedRevoke                   // AuthorizeOwnedRevocation
	pathInviteCancel                  // AuthorizeInvitationCancel
)

func (g *Guard) check(ctx context.Context, op Operation, path checkPath) (Snapshot, error) {
	snap := Snapshot{Terraform: Unknown, Edge: EdgeAbsent}
	if g == nil {
		return snap, fmt.Errorf("%w: guard not configured", ErrInvalidOperation)
	}
	if op.EdgeKey == "" || len(op.ResourceKeys) == 0 || slices.Contains(op.ResourceKeys, "") {
		return snap, fmt.Errorf("%w: edge key and resource keys required", ErrInvalidOperation)
	}
	if op.Share && op.Destructive {
		return snap, fmt.Errorf("%w: a share is not destructive", ErrInvalidOperation)
	}

	// Parents come from the Store, never the caller (Codex finding 1).
	parents, ok, err := g.store.EdgeParents(ctx, op.EdgeKey)
	var scopeErr error
	switch {
	case err != nil:
		parents, scopeErr = nil, fmt.Errorf("%w: parents of %q: %w", ErrOwnershipUnknown, op.EdgeKey, err)
	case !ok || len(parents) == 0 || slices.Contains(parents, ""):
		parents, scopeErr = nil, fmt.Errorf("%w: no canonical parent keys for %q", ErrOwnershipUnknown, op.EdgeKey)
	default:
		snap.ResourceKeys = sortedSet(parents)
		if !slices.Equal(snap.ResourceKeys, sortedSet(op.ResourceKeys)) {
			scopeErr = fmt.Errorf("%w: got %q, %q has %q", ErrScopeMismatch, op.ResourceKeys, op.EdgeKey, snap.ResourceKeys)
		}
	}

	keys := sortedSet(slices.Concat(parents, op.ResourceKeys, []string{op.EdgeKey}))
	var tfErr error
	snap.Terraform, snap.EvidenceDigest, tfErr = g.terraform(ctx, keys, op.EdgeKey)
	tfErr = errors.Join(tfErr, scopeErr)

	edgeRec, ok, err := g.store.Edge(ctx, op.EdgeKey)
	switch {
	case err != nil:
		return snap, errors.Join(tfErr, fmt.Errorf("%w: edge %q: %w", ErrOwnershipUnknown, op.EdgeKey, err))
	case !ok:
		snap.Edge = EdgeAbsent
	case op.Share && edgeRec.BrokerCreated && edgeRec.Shareable:
		snap.Edge = EdgeBrokerOwnedVerified
	case edgeRec.BrokerCreated:
		snap.Edge = EdgeBrokerOwned
	default:
		snap.Edge = EdgeObserved
	}
	if tfErr != nil {
		return snap, tfErr
	}

	privileged := op.Emergency || (op.Destructive && path == pathCheck)
	switch {
	case privileged && !op.Admin:
		return snap, ErrAdminRequired
	case privileged && strings.TrimSpace(op.Reason) == "":
		return snap, ErrReasonRequired
	case path == pathInviteCancel:
		// Only the invitation is withdrawn; no edge is touched.
	case op.Destructive:
		if !ok || !edgeRec.BrokerCreated || !edgeRec.Removable {
			return snap, fmt.Errorf("%w: %q", ErrUnsafeRevocation, op.EdgeKey)
		}
	case op.Share && snap.Edge != EdgeBrokerOwnedVerified:
		return snap, fmt.Errorf("%w: %q is %s, not a verified broker-owned assignment to share", ErrEdgeExists, op.EdgeKey, snap.Edge)
	case ok && !op.Share:
		return snap, fmt.Errorf("%w: %q is %s", ErrEdgeExists, op.EdgeKey, snap.Edge)
	case op.Duration <= 0:
		return snap, fmt.Errorf("%w: duration must be positive", ErrInvalidOperation)
	case op.Emergency && op.Duration > EmergencyMaxDuration:
		return snap, fmt.Errorf("%w: %v", ErrEmergencyCap, op.Duration)
	}
	return snap, nil
}

func sortedSet(s []string) []string { return slices.Compact(slices.Sorted(slices.Values(s))) }

// CheckResources classifies keys the way Check classifies an edge's parents
// (protected > unknown > stale): nil only when every key has fresh
// CONFIRMED_NON_TF evidence. It covers resources a mutation reaches beyond its
// canonical parents, such as every repository an existing GitHub team reaches.
func (g *Guard) CheckResources(ctx context.Context, keys []string) error {
	_, _, err := g.terraform(ctx, keys, "")
	return err
}

// terraform classifies every key and returns the worst status, an evidence
// digest, and the errors joined most severe first (protected, unknown, stale). The edge's own key is
// not reported as a finding: its class is derived from its parents, which are.
func (g *Guard) terraform(ctx context.Context, keys []string, edgeKey string) (TerraformStatus, string, error) {
	now := g.now()
	h := sha256.New()
	var protected, unknown, stale []error
	for _, k := range keys {
		e, ok, err := g.store.TerraformEvidence(ctx, k)
		kind := func(r FindingReason) FindingReason {
			if k == edgeKey {
				return ""
			}
			return r
		}
		switch {
		case err != nil:
			unknown = append(unknown, &keyError{k, "", fmt.Errorf("%w: %q: %w", ErrOwnershipUnknown, k, err)})
		case !ok:
			unknown = append(unknown, &keyError{k, kind(ReasonNotDiscovered), fmt.Errorf("%w: %q: no evidence", ErrOwnershipUnknown, k)})
		case e.Status == ProtectedTerraform:
			protected = append(protected, &keyError{k, kind(ReasonProtected), fmt.Errorf("%w: %q", ErrProtectedTerraform, k)})
		case e.Status != ConfirmedNonTerraform:
			unknown = append(unknown, &keyError{k, kind(ReasonNoSelection), fmt.Errorf("%w: %q: status %q", ErrOwnershipUnknown, k, e.Status)})
		case e.VerifiedAt.After(now) || now.Sub(e.VerifiedAt) > g.ttl:
			stale = append(stale, &keyError{k, kind(ReasonStale), fmt.Errorf("%w: %q verified %s", ErrEvidenceStale, k, e.VerifiedAt.Format(time.RFC3339))})
		}
		fmt.Fprintf(h, "%s %s %s\n", k, e.Status, e.Digest)
	}
	digest := fmt.Sprintf("sha256:%x", h.Sum(nil))
	switch {
	case len(protected) > 0:
		return ProtectedTerraform, digest, errors.Join(slices.Concat(protected, unknown, stale)...)
	case len(unknown) > 0:
		return Unknown, digest, errors.Join(slices.Concat(unknown, stale)...)
	case len(stale) > 0:
		return Unknown, digest, errors.Join(stale...)
	}
	return ConfirmedNonTerraform, digest, nil
}
