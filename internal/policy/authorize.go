package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
)

// Action is a policy-governed transition.
type Action string

// Supported actions.
const (
	ActionRequestCreate   Action = "request.create"
	ActionEmergencyCreate Action = "emergency.create"
	ActionAdminRevoke     Action = "admin.revoke"
)

// Authorization failures. Guard failures use the guard package errors.
var (
	ErrInvalidRequest        = errors.New("policy: invalid request")
	ErrPolicyDenied          = errors.New("policy: denied")
	ErrDurationExceedsPolicy = errors.New("policy: duration exceeds policy maximum")
)

// Request holds only the fields a caller may set. Actor, ownership and
// evaluation context are filled by the server (T-31).
type Request struct {
	Action          Action      `json:"action"`
	Provider        string      `json:"provider"`
	ResourceKeys    []string    `json:"resource_keys"`
	EdgeKey         string      `json:"edge_key"`
	Entitlement     Entitlement `json:"entitlement"`
	DurationSeconds int64       `json:"duration_seconds"`
	Reason          string      `json:"reason"`
}

// DecodeRequest strictly decodes a caller body: unknown fields (for example
// smuggled "actor" or "ownership" claims), wrong types and trailing data are rejected.
func DecodeRequest(r io.Reader) (Request, error) {
	var req Request
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if dec.More() {
		return Request{}, fmt.Errorf("%w: trailing data", ErrInvalidRequest)
	}
	return req, nil
}

// Authorizer composes OPA and the hard guards. OPA allow is necessary, never
// sufficient. A nil Engine models OPA being unavailable: everything is denied
// here, while guard.AuthorizeOwnedRevocation stays usable for owned expiry.
type Authorizer struct {
	Engine *Engine
	Guard  *guard.Guard
	Now    func() time.Time
}

// Authorize returns the policy decision (for audit) and nil only when both
// the policy allowed and every guard passed. Errors are joined, so errors.Is
// reports every layer that denied.
func (a *Authorizer) Authorize(ctx context.Context, actor Actor, req Request) (Decision, error) {
	op := guard.Operation{
		ResourceKeys: req.ResourceKeys,
		EdgeKey:      req.EdgeKey,
		Duration:     time.Duration(req.DurationSeconds) * time.Second,
		Reason:       req.Reason,
	}
	var ep Entrypoint
	switch req.Action {
	case ActionRequestCreate:
		ep = EntrypointRequest
	case ActionEmergencyCreate:
		ep, op.Emergency = EntrypointEmergency, true
	case ActionAdminRevoke:
		ep, op.Destructive = EntrypointAdmin, true
	default:
		return Decision{Code: CodeDeny}, fmt.Errorf("%w: unknown action %q", ErrInvalidRequest, req.Action)
	}
	if req.DurationSeconds > math.MaxInt64/int64(time.Second) {
		return Decision{Code: CodeDeny}, fmt.Errorf("%w: duration overflows", ErrInvalidRequest)
	}

	// One store read feeds both the guard verdict and the policy input.
	snap, guardErr := a.Guard.Check(ctx, op)

	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	in := Input{
		SchemaVersion:   "1",
		Action:          req.Action,
		Actor:           actor,
		Beneficiary:     Principal{GoogleSub: actor.GoogleSub},
		Resource:        Resource{Provider: req.Provider, ResourceKeys: req.ResourceKeys, EdgeKey: req.EdgeKey},
		Entitlement:     req.Entitlement,
		DurationSeconds: req.DurationSeconds,
		Reason:          req.Reason,
		Ownership:       Ownership{Terraform: snap.Terraform, ProviderEdge: snap.Edge, EvidenceDigest: snap.EvidenceDigest},
		Context:         EvalContext{EvaluatedAt: now().UTC()},
	}
	d := a.Engine.Evaluate(ctx, ep, in)

	var policyErr error
	switch {
	case d.Code == CodePolicyError:
		policyErr = d.Err
	case !d.Allow:
		policyErr = ErrPolicyDenied
	case !op.Destructive && req.DurationSeconds > d.MaxDurationSeconds:
		policyErr = fmt.Errorf("%w: %ds > %ds", ErrDurationExceedsPolicy, req.DurationSeconds, d.MaxDurationSeconds)
	}
	return d, errors.Join(guardErr, policyErr)
}
