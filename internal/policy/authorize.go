package policy

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/guard"
)

// Action is a policy-governed transition.
type Action string

// Supported actions.
const (
	ActionRequestCreate      Action = "request.create"
	ActionEmergencyCreate    Action = "emergency.create"
	ActionAdminRevoke        Action = "admin.revoke"
	ActionApprovalApprove    Action = "approval.approve"
	ActionApprovalReject     Action = "approval.reject"
	ActionProvisionPreflight Action = "provision.preflight"
)

// Authorization failures. Guard failures use the guard package errors.
var (
	ErrInvalidRequest        = errors.New("policy: invalid request")
	ErrPolicyDenied          = errors.New("policy: denied")
	ErrDurationExceedsPolicy = errors.New("policy: duration exceeds policy maximum")
	ErrRoleStale             = errors.New("policy: privileged role verification missing or stale")
	ErrSelfApproval          = errors.New("policy: approving your own request requires the self_approver role")
	ErrOnBehalfRequiresAdmin = errors.New("policy: requesting for another beneficiary requires a verified admin")
)

// DefaultMaxRoleAge bounds how old Actor.GroupsVerifiedAt may be for a
// privileged action (emergency, admin, on-behalf) when Authorizer.MaxRoleAge is unset.
const DefaultMaxRoleAge = 5 * time.Minute

// Request holds only the fields a caller may set. Actor, ownership and
// evaluation context are filled by the server (T-31). Beneficiary is set by
// the server from a resolved identity; it is never decoded from a body.
type Request struct {
	Action          Action      `json:"action"`
	Provider        string      `json:"provider"`
	ResourceKeys    []string    `json:"resource_keys"`
	EdgeKey         string      `json:"edge_key"`
	Entitlement     Entitlement `json:"entitlement"`
	DurationSeconds int64       `json:"duration_seconds"`
	Reason          string      `json:"reason"`
	Beneficiary     Principal   `json:"-"` // zero means the actor
	IAM             *IAMContext `json:"-"` // server-derived (provider aws); never decoded
}

// DecodeRequest strictly decodes a caller body: unknown or miscased fields
// (for example smuggled "actor" or "ownership" claims), duplicate keys, wrong
// types and trailing data are rejected.
func DecodeRequest(r io.Reader) (Request, error) {
	var req Request
	if err := json.UnmarshalRead(r, &req, json.RejectUnknownMembers(true)); err != nil {
		return Request{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return req, nil
}

// Approval is an approve or reject decision on a stored request. Every field
// comes from the stored request, the server or the approver's validated body.
type Approval struct {
	Action                       Action // ActionApprovalApprove | ActionApprovalReject
	RequestID                    string
	RequesterSub, BeneficiarySub string
	RequiredApprovers            []string
	Provider                     string
	ResourceKeys                 []string
	EdgeKey                      string
	Entitlement                  Entitlement
	RequestedDurationSeconds     int64
	ApprovedDurationSeconds      int64  // approve only; must be in (0, decision max]
	Reason                       string // required to reject
	IAM                          *IAMContext
}

// Provision is the worker's preflight view of an approved grant.
type Provision struct {
	GrantID, RequestID       string
	Beneficiary              Principal
	RequiredApprovers        []string
	Provider                 string
	ResourceKeys             []string
	EdgeKey                  string
	Entitlement              Entitlement
	ApprovedDurationSeconds  int64
	RequestedDurationSeconds int64
	Emergency                bool
	Reason                   string
	// Share asks to add this grant's reference to the edge's existing exact
	// verified broker-owned assignment, with no provider write (T-05). The
	// guard and the policy see it as provider_edge BROKER_OWNED_VERIFIED.
	Share bool
	IAM   *IAMContext
}

// Authorizer composes OPA and the hard guards. OPA allow is necessary, never
// sufficient. A nil Engine models OPA being unavailable: everything is denied
// here, while guard.AuthorizeOwnedRevocation stays usable for owned expiry.
type Authorizer struct {
	Engine     *Engine
	Guard      *guard.Guard
	Now        func() time.Time
	MaxRoleAge time.Duration // <= 0 means DefaultMaxRoleAge
}

func (a *Authorizer) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// roleFresh reports ErrRoleStale unless actor's groups were verified within MaxRoleAge.
func (a *Authorizer) roleFresh(actor Actor, at time.Time) error {
	maxAge := a.MaxRoleAge
	if maxAge <= 0 {
		maxAge = DefaultMaxRoleAge
	}
	v := actor.GroupsVerifiedAt
	if v.IsZero() || v.After(at) || at.Sub(v) > maxAge {
		return fmt.Errorf("%w: groups verified at %s, max age %v", ErrRoleStale, v.Format(time.RFC3339), maxAge)
	}
	return nil
}

func validDuration(s int64) error {
	// Validate the raw integer before converting: a large negative value would
	// wrap to a small positive time.Duration.
	if s <= 0 || s > math.MaxInt64/int64(time.Second) {
		return fmt.Errorf("%w: duration_seconds %d out of range", ErrInvalidRequest, s)
	}
	return nil
}

// denied is a recordable deny for a failure before any evaluation.
func denied(ep Entrypoint, action Action, err error) (Decision, error) {
	return Decision{ID: uuid.Must(uuid.NewV7()).String(), Entrypoint: ep, Code: CodeDeny,
		Input: Input{SchemaVersion: SchemaVersion, Action: action}}, err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Authorize returns the policy decision (for audit) and nil only when both
// the policy allowed and every guard passed. Errors are joined, so errors.Is
// reports every layer that denied. Privileged actions (emergency, admin
// revoke, a request for another beneficiary) also require
// actor.GroupsVerifiedAt within MaxRoleAge of now (ErrRoleStale otherwise).
// Policy input carries the Store's canonical resource keys, not the caller's.
func (a *Authorizer) Authorize(ctx context.Context, actor Actor, req Request) (Decision, error) {
	if a == nil {
		d, _ := denied(EntrypointRequest, req.Action, nil)
		d.Code = CodePolicyError
		return d, fmt.Errorf("%w: authorizer not configured", ErrPolicyError)
	}
	evaluatedAt := a.now()
	isAdmin := slices.Contains(actor.Roles, "admin") // actor is server-built; never policy output
	op := guard.Operation{ResourceKeys: req.ResourceKeys, EdgeKey: req.EdgeKey, Reason: req.Reason, Admin: isAdmin}
	var ep Entrypoint
	switch req.Action {
	case ActionRequestCreate:
		ep = EntrypointRequest
	case ActionEmergencyCreate:
		ep, op.Emergency = EntrypointEmergency, true
	case ActionAdminRevoke:
		ep, op.Destructive = EntrypointAdmin, true
	default:
		return denied(EntrypointRequest, req.Action, fmt.Errorf("%w: unknown action %q", ErrInvalidRequest, req.Action))
	}
	if !op.Destructive { // destructive ops carry no duration
		if err := validDuration(req.DurationSeconds); err != nil {
			return denied(ep, req.Action, err)
		}
		op.Duration = time.Duration(req.DurationSeconds) * time.Second
	}
	beneficiary := req.Beneficiary
	if beneficiary.GoogleSub == "" {
		beneficiary.GoogleSub = actor.GoogleSub
	}
	onBehalf := beneficiary.GoogleSub != actor.GoogleSub && !op.Destructive

	// Privileges are re-evaluated at decision time (ADR-0005): a stale or
	// missing group verification is not a server-verified admin role.
	var hardErr error
	if op.Emergency || op.Destructive || onBehalf {
		if hardErr = a.roleFresh(actor, evaluatedAt); hardErr != nil {
			op.Admin, isAdmin = false, false
		}
	}
	if onBehalf && !isAdmin {
		hardErr = errors.Join(hardErr, ErrOnBehalfRequiresAdmin)
	}

	info := RequestInfo{RequesterSub: actor.GoogleSub, BeneficiarySub: beneficiary.GoogleSub,
		RequiredApprovers: []string{}, RequestedDurationSeconds: req.DurationSeconds}
	in := Input{Action: req.Action, Actor: actor, Beneficiary: beneficiary, Request: info,
		Resource: Resource{Provider: req.Provider, EdgeKey: req.EdgeKey}, Entitlement: req.Entitlement,
		DurationSeconds: req.DurationSeconds, Reason: req.Reason}
	d, err := a.decide(ctx, ep, in, op, evaluatedAt, !op.Destructive)
	return d, errors.Join(hardErr, err)
}

// AuthorizeApproval decides approve/reject of a stored request. Go refuses,
// independently of OPA, an approver who is the requester or the beneficiary
// without the self_approver role (T-28), group verification older than
// MaxRoleAge, an approved duration outside (0, min(requested, decision max)],
// and a blank rejection reason. The caller checks the
// request version. No provider guard runs: approving never mutates a provider.
func (a *Authorizer) AuthorizeApproval(ctx context.Context, actor Actor, ap Approval) (Decision, error) {
	if a == nil {
		d, _ := denied(EntrypointApproval, ap.Action, nil)
		d.Code = CodePolicyError
		return d, fmt.Errorf("%w: authorizer not configured", ErrPolicyError)
	}
	duration := ap.ApprovedDurationSeconds
	var hardErr error
	switch ap.Action {
	case ActionApprovalApprove:
		if err := validDuration(duration); err != nil {
			return denied(EntrypointApproval, ap.Action, err)
		}
		// An approver may only shorten (ADR-0009 item 7), whatever the policy allows.
		if duration > ap.RequestedDurationSeconds {
			hardErr = fmt.Errorf("%w: approved %ds > requested %ds", ErrDurationExceedsPolicy, duration, ap.RequestedDurationSeconds)
		}
	case ActionApprovalReject:
		duration = ap.RequestedDurationSeconds
		if strings.TrimSpace(ap.Reason) == "" {
			hardErr = guard.ErrReasonRequired
		}
	default:
		return denied(EntrypointApproval, ap.Action, fmt.Errorf("%w: unknown action %q", ErrInvalidRequest, ap.Action))
	}
	if (actor.GoogleSub == ap.RequesterSub || actor.GoogleSub == ap.BeneficiarySub) && !slices.Contains(actor.Roles, "self_approver") {
		hardErr = errors.Join(hardErr, ErrSelfApproval)
	}
	evaluatedAt := a.now()
	// Approver authority comes from directory groups, which are never served stale (ADR-0005).
	hardErr = errors.Join(hardErr, a.roleFresh(actor, evaluatedAt))
	info := RequestInfo{ID: ap.RequestID, RequesterSub: ap.RequesterSub, BeneficiarySub: ap.BeneficiarySub,
		RequiredApprovers: nonNil(ap.RequiredApprovers), RequestedDurationSeconds: ap.RequestedDurationSeconds}
	op := guard.Operation{ResourceKeys: ap.ResourceKeys, EdgeKey: ap.EdgeKey}
	in := Input{Action: ap.Action, Actor: actor, Beneficiary: Principal{GoogleSub: ap.BeneficiarySub}, Request: info,
		Resource: Resource{Provider: ap.Provider, EdgeKey: ap.EdgeKey}, Entitlement: ap.Entitlement,
		DurationSeconds: duration, Reason: ap.Reason}
	d, err := a.decide(ctx, EntrypointApproval, in, op, evaluatedAt, ap.Action == ActionApprovalApprove)
	return d, errors.Join(hardErr, err)
}

// AuthorizeProvision is the worker preflight decision (spec 7.2): the guard
// re-reads ownership and the current policy re-evaluates the approved grant.
// requester is the request-time role snapshot, so no role-age check applies
// (docs/phase-1-plan.md risk 2). The Snapshot is the guard's trusted view.
func (a *Authorizer) AuthorizeProvision(ctx context.Context, requester Actor, p Provision) (Decision, guard.Snapshot, error) {
	if a == nil {
		d, _ := denied(EntrypointProvision, ActionProvisionPreflight, nil)
		d.Code = CodePolicyError
		return d, guard.Snapshot{Terraform: guard.Unknown, Edge: guard.EdgeAbsent}, fmt.Errorf("%w: authorizer not configured", ErrPolicyError)
	}
	if err := validDuration(p.ApprovedDurationSeconds); err != nil {
		d, err := denied(EntrypointProvision, ActionProvisionPreflight, err)
		return d, guard.Snapshot{Terraform: guard.Unknown, Edge: guard.EdgeAbsent}, err
	}
	op := guard.Operation{
		ResourceKeys: p.ResourceKeys, EdgeKey: p.EdgeKey, Emergency: p.Emergency, Reason: p.Reason, Share: p.Share,
		Admin:    slices.Contains(requester.Roles, "admin"),
		Duration: time.Duration(p.ApprovedDurationSeconds) * time.Second,
	}
	beneficiary := p.Beneficiary
	if beneficiary.GoogleSub == "" {
		beneficiary.GoogleSub = requester.GoogleSub
	}
	info := RequestInfo{ID: p.RequestID, RequesterSub: requester.GoogleSub, BeneficiarySub: beneficiary.GoogleSub,
		RequiredApprovers: nonNil(p.RequiredApprovers), RequestedDurationSeconds: p.RequestedDurationSeconds}
	in := Input{Action: ActionProvisionPreflight, Actor: requester, Beneficiary: beneficiary, Request: info,
		Resource: Resource{Provider: p.Provider, EdgeKey: p.EdgeKey}, Entitlement: p.Entitlement,
		DurationSeconds: p.ApprovedDurationSeconds, Reason: p.Reason}
	snap, guardErr := a.Guard.Check(ctx, op)
	d, err := a.evaluate(ctx, EntrypointProvision, in, snap, a.now(), true)
	d.guard = guardResult(guardErr)
	return d, snap, errors.Join(guardErr, err)
}

// decide runs the guard (except for approvals) and OPA on one ownership snapshot.
func (a *Authorizer) decide(ctx context.Context, ep Entrypoint, in Input, op guard.Operation, at time.Time, capped bool) (Decision, error) {
	snap := guard.Snapshot{ResourceKeys: op.ResourceKeys, Terraform: guard.Unknown, Edge: guard.EdgeAbsent, EvidenceDigest: emptyDigest}
	var guardErr error
	runGuard := ep != EntrypointApproval
	if runGuard {
		// One store read feeds both the guard verdict and the policy input.
		snap, guardErr = a.Guard.Check(ctx, op)
	}
	d, err := a.evaluate(ctx, ep, in, snap, at, capped)
	if runGuard {
		d.guard = guardResult(guardErr)
	}
	return d, errors.Join(guardErr, err)
}

// emptyDigest is the evidence digest of "no ownership evidence" (approvals).
var emptyDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(nil))

func guardResult(err error) string {
	if err != nil {
		return "DENY"
	}
	return "PASS"
}

// evaluate fills the trusted parts of in (schema, canonical keys, ownership,
// clock) from snap and runs OPA. capped enforces duration <= decision max.
func (a *Authorizer) evaluate(ctx context.Context, ep Entrypoint, in Input, snap guard.Snapshot, at time.Time, capped bool) (Decision, error) {
	in.SchemaVersion = SchemaVersion
	in.Actor.Roles, in.Actor.Groups = nonNil(in.Actor.Roles), nonNil(in.Actor.Groups)
	in.Resource.ResourceKeys = snap.ResourceKeys
	in.Ownership = Ownership{Terraform: snap.Terraform, ProviderEdge: snap.Edge, EvidenceDigest: snap.EvidenceDigest}
	in.Context = EvalContext{EvaluatedAt: at.UTC()}
	duration := in.DurationSeconds
	d := a.Engine.Evaluate(ctx, ep, in)
	switch {
	case d.Code == CodePolicyError:
		return d, d.Err
	case !d.Allow:
		return d, ErrPolicyDenied
	case capped && duration > d.MaxDurationSeconds:
		return d, fmt.Errorf("%w: %ds > %ds", ErrDurationExceedsPolicy, duration, d.MaxDurationSeconds)
	}
	return d, nil
}

// Record converts d and the final authorization error into the audit row
// (spec 7.4): bundle digest, entrypoint, input evidence and its digest, the
// policy code, and the Go guard outcome (SKIPPED when the guard did not run).
// authzErr, the joined error from Authorize*, is recorded as the guard error
// so Go hard-check denials are visible even when OPA allowed.
func (d Decision) Record(actorID *uuid.UUID, authzErr error) audit.DecisionRecord {
	id, err := uuid.Parse(d.ID)
	if err != nil {
		id = uuid.Must(uuid.NewV7())
	}
	code := d.Code
	if code == "" {
		code = CodeDeny
	}
	r := audit.DecisionRecord{
		ID: id, Entrypoint: string(d.Entrypoint), Action: string(d.Input.Action), BundleSHA256: d.PolicyRevision,
		Code: string(code), Allow: code == CodeAllow, Reasons: d.Reasons, InputEvidence: d.Input,
		GuardResult: d.guard, ActorID: actorID,
	}
	if r.Entrypoint == "" {
		r.Entrypoint = "none"
	}
	if r.Action == "" {
		r.Action = "unknown"
	}
	if r.GuardResult == "" {
		r.GuardResult = "SKIPPED"
	}
	if b, err := json.Marshal(d.Input, json.Deterministic(true)); err == nil {
		r.InputDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	}
	if d.Err != nil {
		r.EvalError = d.Err.Error()
	}
	if authzErr != nil {
		r.GuardError = authzErr.Error()
	}
	return r
}
