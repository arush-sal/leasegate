// Package providers is the frozen provider-neutral adapter contract (spec 9.1).
// Providers return observations only: they never touch lifecycle tables; the
// orchestrator computes transitions and audit. Phase 1 has only the mock
// (internal/providers/mock).
package providers

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
)

// ErrPermanent marks non-retryable failures (auth denied, protected resource,
// missing prerequisite, policy error): spec 8.3 "retry only transient".
var ErrPermanent = errors.New("providers: permanent")

// Scope is one approved provider scope (account, cluster, org).
type Scope struct {
	Provider domain.ProviderKind
	ScopeKey string
}

// Target is the canonical edge a grant would create or remove.
type Target struct {
	Provider     domain.ProviderKind
	EdgeKey      string
	ResourceKeys []string
	PrincipalID  string
}

// Resource is one discovered resource or edge. Tags carry the provider tags
// discovery compares against the scope protect tag (ADR-0012). Metadata is
// non-identifying review evidence stored in resources.metadata (for IAM: the
// awsiam.Meta* keys, such as a policy's default-version document).
type Resource struct {
	Key, Kind   string
	ParentKeys  []string
	ProviderIDs map[string]string
	Tags        map[string]string
	Metadata    map[string]string
}

// ObservedState is a provider readback of one target.
//
// CreatedByOperation is optional operation-bound creation evidence: the
// Operation.ID the provider itself attributes the edge's creation to (an
// idempotency or creation token), or, with the edge absent, the pending
// Invitation's. An edge from an accepted invitation carries the operation that
// issued it: mandatory for any adapter that returns OutcomeInvited (ADR-0014,
// conformance check in contract_test.go). Otherwise zero means the provider
// cannot tell. It is the only proof of broker creation for an APPLY whose result was
// never recorded (a crash or error around the call) and for an edge appearing
// on an invitation; without it such an edge or invitation is never adopted
// (SEC-003).
type ObservedState struct {
	Target             Target
	Present            bool
	Attributes         map[string]string
	Hash               string
	ObservedAt         time.Time
	CreatedByOperation uuid.UUID
	// Invitation is the provider's pending invitation id for the target ("" none),
	// whether or not the edge is present. A pending invitation is never access.
	Invitation string
}

// ApprovedRequest is the immutable approved grant handed to Plan.
type ApprovedRequest struct {
	GrantID          uuid.UUID
	Target           Target
	Entitlement      domain.Entitlement
	Duration         time.Duration
	ApprovedDiffHash string
}

// OpKind is APPLY or REVOKE.
type OpKind string

// Operation kinds.
const (
	OpApply  OpKind = "APPLY"
	OpRevoke OpKind = "REVOKE"
)

// RetryClass is TRANSIENT or PERMANENT.
type RetryClass string

// Retry classes.
const (
	RetryTransient RetryClass = "TRANSIENT"
	RetryPermanent RetryClass = "PERMANENT"
)

// Operation is one immutable provider mutation (provider_operations row).
type Operation struct {
	ID                            uuid.UUID
	Kind                          OpKind
	Target                        Target
	Entitlement                   domain.Entitlement
	ApprovedDiffHash, PrincipalID string
	Precondition                  ObservedState
	Origin                        string
	Timeout                       time.Duration
	RetryClass                    RetryClass
	CorrelationID                 string
}

// Plan is the exact intended diff plus rollback for one grant.
type Plan struct {
	GrantID              uuid.UUID
	ApprovedDiffHash     string
	Operations, Rollback []Operation
}

// Evidence is the preflight readback with its digest.
type Evidence struct {
	Observed ObservedState
	Digest   string
}

// Outcome is what a provider write produced.
type Outcome string

// Outcomes. Contract (SEC-003): Apply returns OutcomeApplied only when this
// call created the edge, and OutcomeNoopAlreadyPresent whenever the edge
// already existed, even if the provider API itself treats the write as an
// idempotent success. Ownership is decided on that distinction: an adapter
// that reports an existing edge as Applied makes an out-of-band edge look
// broker-created. Real adapters get a conformance test for this (Phase 4).
const (
	OutcomeApplied            Outcome = "APPLIED"
	OutcomeNoopAlreadyPresent Outcome = "NOOP_ALREADY_PRESENT"
	OutcomeInvited            Outcome = "INVITED"
)

// OperationResult is a provider write result (never proof of access).
type OperationResult struct {
	Outcome                         Outcome
	ProviderRequestID, InvitationID string
}

// Verification is a post-write readback.
type Verification struct {
	Present, MatchesExpected bool
	Observed                 ObservedState
}

// Difference is one reconcile finding.
type Difference struct {
	EdgeKey, Kind      string
	Expected, Observed ObservedState
}

// Provider is implemented by every adapter. Apply and Revoke must be
// idempotent with readback: River is at-least-once (T-25).
type Provider interface {
	// Discover reads one chunk of a discovery pass over scope, starting at cursor ("" starts the pass), and
	// returns the chunk's resources and the cursor of the next chunk ("" when the pass is complete). A chunk is
	// bounded work (one provider listing page and its per-item reads) so the worker commits and checkpoints
	// between chunks within its job timeout. Cursors are opaque and valid only for the same scope; an unusable
	// cursor is ErrPermanent (the worker restarts the pass).
	Discover(ctx context.Context, scope Scope, cursor string) (rs []Resource, next string, err error)
	Inspect(ctx context.Context, target Target) (ObservedState, error)
	Plan(ctx context.Context, req ApprovedRequest, observed ObservedState) (Plan, error)
	Preflight(ctx context.Context, plan Plan) (Evidence, error)
	Apply(ctx context.Context, op Operation) (OperationResult, error)
	VerifyApply(ctx context.Context, op Operation) (Verification, error)
	Revoke(ctx context.Context, op Operation) (OperationResult, error)
	VerifyRevoke(ctx context.Context, op Operation) (Verification, error)
	// CancelInvitation withdraws the pending invitation invitationID that the
	// APPLY op created, and nothing else: an accepted edge is never touched.
	// Idempotent (already gone is success). Success is not proof: the caller
	// reads back (ObservedState.Invitation) before declaring it gone.
	CancelInvitation(ctx context.Context, op Operation, invitationID string) (OperationResult, error)
	Reconcile(ctx context.Context, scope Scope) ([]Difference, error)
}

// DiscoverAll reads a whole discovery pass, every chunk, in one call (CLI and tests; the worker checkpoints
// per chunk instead).
func DiscoverAll(ctx context.Context, p Provider, scope Scope) ([]Resource, error) {
	var out []Resource
	for cursor := ""; ; {
		rs, next, err := p.Discover(ctx, scope, cursor)
		if err != nil {
			return out, err
		}
		out = append(out, rs...)
		if next == "" {
			return out, nil
		}
		cursor = next
	}
}

// Registry maps provider kinds to adapters.
type Registry map[domain.ProviderKind]Provider
