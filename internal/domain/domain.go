// Package domain is LeaseGate's frozen lifecycle contract (spec 8.2, 10):
// request and grant states, the typed transition tables, reason and error
// codes, roles and the approved-scope hash. Every list here must equal the
// matching SQL CHECK in migrations/ (the migration test inserts each value).
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
)

// Sentinel errors shared by the store and API layers.
var (
	ErrIllegalTransition      = errors.New("domain: illegal state transition")
	ErrConcurrentStateChanged = errors.New("domain: concurrent state change")
	ErrNotFound               = errors.New("domain: not found")
)

// RequestState is the lifecycle state of a request (spec 8.2).
type RequestState string

// Request states.
const (
	RequestDraft           RequestState = "DRAFT"
	RequestPendingApproval RequestState = "PENDING_APPROVAL"
	RequestApproved        RequestState = "APPROVED"
	RequestRejected        RequestState = "REJECTED"
	RequestTimedOut        RequestState = "TIMED_OUT"
	RequestCancelled       RequestState = "CANCELLED"
	RequestBlocked         RequestState = "BLOCKED"
)

// RequestStates lists every request state (SQL CHECK parity).
var RequestStates = []RequestState{RequestDraft, RequestPendingApproval, RequestApproved, RequestRejected,
	RequestTimedOut, RequestCancelled, RequestBlocked}

// GrantState is the lifecycle state of a grant (spec 8.2).
type GrantState string

// Grant states.
const (
	GrantPlanned       GrantState = "PLANNED"
	GrantPreflight     GrantState = "PREFLIGHT"
	GrantProvisioning  GrantState = "PROVISIONING"
	GrantInvited       GrantState = "INVITED"
	GrantVerifying     GrantState = "VERIFYING"
	GrantActive        GrantState = "ACTIVE"
	GrantBlocked       GrantState = "BLOCKED"
	GrantCancelled     GrantState = "CANCELLED"
	GrantExpired       GrantState = "EXPIRED"
	GrantRevoking      GrantState = "REVOKING"
	GrantVerifyRevoke  GrantState = "VERIFY_REVOKE"
	GrantRevoked       GrantState = "REVOKED"
	GrantRevokeOverdue GrantState = "REVOKE_OVERDUE"
	// GrantReleased: this grant's reference was released while other grants
	// still hold the shared broker-owned edge (Round 38, owner-confirmed 2026-11-29; naming of RELEASED_SHARED still open).
	GrantReleased GrantState = "RELEASED"
)

// GrantStates lists every grant state (SQL CHECK parity).
var GrantStates = []GrantState{GrantPlanned, GrantPreflight, GrantProvisioning, GrantInvited, GrantVerifying,
	GrantActive, GrantBlocked, GrantCancelled, GrantExpired, GrantRevoking, GrantVerifyRevoke, GrantRevoked,
	GrantRevokeOverdue, GrantReleased}

// Terminal reports whether no further transition is possible.
func (s GrantState) Terminal() bool {
	return s == GrantRevoked || s == GrantReleased || s == GrantCancelled
}

// OverdueWatched reports whether the pure-SQL overdue detector watches s.
func (s GrantState) OverdueWatched() bool {
	return s == GrantActive || s == GrantExpired || s == GrantRevoking || s == GrantVerifyRevoke
}

// Event names a transition trigger.
type Event string

// Events.
const (
	EventSubmit         Event = "submit"
	EventCancel         Event = "cancel"
	EventApprove        Event = "approve"
	EventReject         Event = "reject"
	EventTimeout        Event = "timeout"
	EventBlock          Event = "block"
	EventPreflight      Event = "preflight"
	EventPass           Event = "pass"
	EventShare          Event = "share"
	EventApplied        Event = "applied"
	EventInvited        Event = "invited"
	EventAccepted       Event = "accepted"
	EventRollback       Event = "rollback"
	EventVerified       Event = "verified"
	EventExpire         Event = "expire"
	EventRevoke         Event = "revoke"
	EventRevokeSent     Event = "revoke_sent"
	EventReleaseShared  Event = "release_shared"
	EventRevokeVerified Event = "revoke_verified"
	EventRetry          Event = "retry"
	EventOverdue        Event = "overdue"
	EventAdminRetry     Event = "admin_retry"
)

// Events lists every event.
var Events = []Event{EventSubmit, EventCancel, EventApprove, EventReject, EventTimeout, EventBlock, EventPreflight,
	EventPass, EventShare, EventApplied, EventInvited, EventAccepted, EventRollback, EventVerified, EventExpire,
	EventRevoke, EventRevokeSent, EventReleaseShared, EventRevokeVerified, EventRetry, EventOverdue, EventAdminRetry}

// ActorKind is who triggers a transition.
type ActorKind string

// Actor kinds.
const (
	ActorUser   ActorKind = "user"
	ActorAdmin  ActorKind = "admin"
	ActorWorker ActorKind = "worker"
	ActorSystem ActorKind = "system"
)

// ActorKinds lists every actor kind (SQL CHECK parity).
var ActorKinds = []ActorKind{ActorUser, ActorAdmin, ActorWorker, ActorSystem}

// Role is a server-verified LeaseGate role.
type Role string

// Roles.
const (
	RoleRequester    Role = "requester"
	RoleApprover     Role = "approver"
	RoleAdmin        Role = "admin"
	RoleAuditor      Role = "auditor"
	RoleSelfApprover Role = "self_approver"
)

// Roles lists every role.
var Roles = []Role{RoleRequester, RoleApprover, RoleAdmin, RoleAuditor, RoleSelfApprover}

// ProviderKind names a provider adapter.
type ProviderKind string

// Providers.
const (
	ProviderAWS    ProviderKind = "aws"
	ProviderEKS    ProviderKind = "eks"
	ProviderGitHub ProviderKind = "github"
	ProviderMock   ProviderKind = "mock"
)

// ProviderKinds lists every provider (SQL CHECK parity).
var ProviderKinds = []ProviderKind{ProviderAWS, ProviderEKS, ProviderGitHub, ProviderMock}

// Channel identity mapping providers (Phase 5): a Slack user (T<team>:U<user>)
// or Jira accountId bound to an identity by portal link code or admin review.
const (
	MappingSlack ProviderKind = "slack"
	MappingJira  ProviderKind = "jira"
)

// MappingProviders lists identity_mappings.provider values (SQL CHECK parity).
var MappingProviders = []ProviderKind{ProviderAWS, ProviderEKS, ProviderGitHub, ProviderMock, MappingSlack, MappingJira}

// ReasonCode explains a state (spec 8.2: reason codes, not states).
type ReasonCode string

// Reason codes (Phase 0 names kept).
const (
	ReasonPolicyDenied           ReasonCode = "POLICY_DENIED"
	ReasonPolicyEvaluationError  ReasonCode = "POLICY_EVALUATION_ERROR"
	ReasonProtectedTerraform     ReasonCode = "PROTECTED_TERRAFORM"
	ReasonOwnershipUnknown       ReasonCode = "OWNERSHIP_UNKNOWN"
	ReasonEvidenceStale          ReasonCode = "EVIDENCE_STALE"
	ReasonAlreadyHasAccess       ReasonCode = "ALREADY_HAS_ACCESS"
	ReasonScopeConflict          ReasonCode = "SCOPE_CONFLICT"
	ReasonExternalPrerequisite   ReasonCode = "EXTERNAL_PREREQUISITE"
	ReasonInvitationPending      ReasonCode = "INVITATION_PENDING"
	ReasonProviderUnavailable    ReasonCode = "PROVIDER_UNAVAILABLE"
	ReasonRevokePermanentFailure ReasonCode = "REVOKE_PERMANENT_FAILURE"
	ReasonRevokeGuardDenied      ReasonCode = "REVOKE_GUARD_DENIED"
	ReasonAmbiguousOwnership     ReasonCode = "AMBIGUOUS_OWNERSHIP"
	ReasonReleasedShared         ReasonCode = "RELEASED_SHARED"
	ReasonVerifyTimeout          ReasonCode = "VERIFY_TIMEOUT"
	ReasonJobDeadlettered        ReasonCode = "JOB_DEADLETTERED"
	ReasonRequesterCancelled     ReasonCode = "REQUESTER_CANCELLED"
	ReasonSurrendered            ReasonCode = "SURRENDERED"
	ReasonAdminRevoked           ReasonCode = "ADMIN_REVOKED"
	ReasonExpired                ReasonCode = "EXPIRED"
	ReasonDrifted                ReasonCode = "DRIFTED"
	ReasonWaitingAdmin           ReasonCode = "WAITING_ADMIN"
)

// ReasonCodes lists every reason code (SQL CHECK parity).
var ReasonCodes = []ReasonCode{ReasonPolicyDenied, ReasonPolicyEvaluationError, ReasonProtectedTerraform,
	ReasonOwnershipUnknown, ReasonEvidenceStale, ReasonAlreadyHasAccess, ReasonScopeConflict,
	ReasonExternalPrerequisite, ReasonInvitationPending, ReasonProviderUnavailable, ReasonRevokePermanentFailure,
	ReasonRevokeGuardDenied, ReasonAmbiguousOwnership, ReasonReleasedShared, ReasonVerifyTimeout,
	ReasonJobDeadlettered, ReasonRequesterCancelled, ReasonSurrendered, ReasonAdminRevoked, ReasonExpired,
	ReasonDrifted, ReasonWaitingAdmin}

// ErrorCode is the API error taxonomy (spec 10, plus Phase 1 additions).
type ErrorCode string

// Error codes.
const (
	ErrCodeNotAuthorized           ErrorCode = "NOT_AUTHORIZED"
	ErrCodePolicyDenied            ErrorCode = "POLICY_DENIED"
	ErrCodeProtectedTerraform      ErrorCode = "PROTECTED_TERRAFORM"
	ErrCodeOwnershipUnknown        ErrorCode = "OWNERSHIP_UNKNOWN"
	ErrCodeAlreadyHasAccess        ErrorCode = "ALREADY_HAS_ACCESS"
	ErrCodeBroaderScopeRequiresAck ErrorCode = "BROADER_SCOPE_REQUIRES_ACK"
	ErrCodeApprovalPending         ErrorCode = "APPROVAL_PENDING"
	ErrCodeExternalPrerequisite    ErrorCode = "EXTERNAL_PREREQUISITE"
	ErrCodeInvitationPending       ErrorCode = "INVITATION_PENDING"
	ErrCodeProviderUnavailable     ErrorCode = "PROVIDER_UNAVAILABLE"
	ErrCodeConcurrentStateChanged  ErrorCode = "CONCURRENT_STATE_CHANGED"
	ErrCodeRevokeUnsafe            ErrorCode = "REVOKE_UNSAFE"
	ErrCodeRevokeOverdue           ErrorCode = "REVOKE_OVERDUE"
	ErrCodePolicyEvaluationError   ErrorCode = "POLICY_EVALUATION_ERROR"
	ErrCodeOutOfScope              ErrorCode = "OUT_OF_SCOPE"
	ErrCodeInvalidRequest          ErrorCode = "INVALID_REQUEST"
	ErrCodeNotFound                ErrorCode = "NOT_FOUND"
	ErrCodeRateLimited             ErrorCode = "RATE_LIMITED"
	ErrCodeIdempotencyConflict     ErrorCode = "IDEMPOTENCY_CONFLICT"
	ErrCodeNotConfigured           ErrorCode = "NOT_CONFIGURED" // the feature is not enabled in this deployment
)

// ErrorCodes lists every API error code.
var ErrorCodes = []ErrorCode{ErrCodeNotAuthorized, ErrCodePolicyDenied, ErrCodeProtectedTerraform,
	ErrCodeOwnershipUnknown, ErrCodeAlreadyHasAccess, ErrCodeBroaderScopeRequiresAck, ErrCodeApprovalPending,
	ErrCodeExternalPrerequisite, ErrCodeInvitationPending, ErrCodeProviderUnavailable, ErrCodeConcurrentStateChanged,
	ErrCodeRevokeUnsafe, ErrCodeRevokeOverdue, ErrCodePolicyEvaluationError, ErrCodeOutOfScope, ErrCodeInvalidRequest,
	ErrCodeNotFound, ErrCodeRateLimited, ErrCodeIdempotencyConflict, ErrCodeNotConfigured}

// Entitlement is the requested permission on the target. IAM is set only for
// provider aws (Phase 2), EKS only for provider eks (Phase 3), GitHub only for
// provider github kind github_team_member (Phase 4); all are omitted when nil
// so existing scope hashes are unchanged.
type Entitlement struct {
	Kind       string             `json:"kind"`
	Permission string             `json:"permission"`
	IAM        *IAMEntitlement    `json:"iam,omitzero"`
	EKS        *EKSEntitlement    `json:"eks,omitzero"`
	GitHub     *GitHubEntitlement `json:"github,omitzero"`
}

// GitHubEntitlement is the caller's GitHub detail, immutable with the request
// scope. Repos lists the repository keys an existing-team membership request
// is for (spec 4.3, GH-014): the approval main view shows them as requested;
// any other repository the team reaches is extra scope (GH-019). Validated by
// github.CheckEntitlement.
type GitHubEntitlement struct {
	Repos []string `json:"repos,omitzero"`
}

// EKSEntitlement is the caller's EKS detail, immutable with the request
// scope. For kind eks_access_policy_association the Permission is the access
// scope type (cluster | namespace); Namespaces lists a namespace scope's
// literal namespaces (canonicalized by eks.ScopeOf).
type EKSEntitlement struct {
	Namespaces []string `json:"namespaces,omitzero"`
}

// IAMEntitlement is the caller's IAM detail, immutable with the request scope.
// PolicyDocument is the identity-policy JSON for a broker-owned temporary
// policy (kind iam_custom_policy). RequestedActions/RequestedResources are the
// guided-builder intent an existing policy is compared against
// (BROADER_THAN_REQUESTED, IAM-003).
type IAMEntitlement struct {
	PolicyDocument     string   `json:"policy_document,omitzero"`
	RequestedActions   []string `json:"requested_actions,omitzero"`
	RequestedResources []string `json:"requested_resources,omitzero"`
}

// Scope is the immutable requested scope. ResourceKeys are server-derived
// from the resources table, never taken from the caller (T-31).
type Scope struct {
	Provider      ProviderKind `json:"provider"`
	EdgeKey       string       `json:"edge_key"`
	ResourceKeys  []string     `json:"resource_keys"`
	Entitlement   Entitlement  `json:"entitlement"`
	BeneficiaryID uuid.UUID    `json:"beneficiary_id"`
}

// ApprovedDiffHash is "sha256:<hex>" over deterministic JSON of the scope
// (resource keys sorted and de-duplicated) and the approved duration.
func ApprovedDiffHash(s Scope, approvedDurationSeconds int64) string {
	s.ResourceKeys = slices.Compact(slices.Sorted(slices.Values(s.ResourceKeys)))
	b, err := json.Marshal(struct {
		Scope           Scope `json:"scope"`
		DurationSeconds int64 `json:"approved_duration_seconds"`
	}{s, approvedDurationSeconds}, json.Deterministic(true))
	if err != nil { // only plain strings and ints: unreachable
		panic(fmt.Sprintf("domain: marshal scope: %v", err))
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
