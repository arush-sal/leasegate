package awsiam

import (
	"context"
	"fmt"

	"github.com/arush-sal/leasegate/internal/providers"
)

// Provider is the AWS IAM adapter. Stub: every call fails permanently until
// workstream A implements it behind a narrow SDK client interface with fakes.
// It never edits trust policies, credentials or inline policies, and never
// claims or removes an edge it did not create (SEC-003).
type Provider struct{}

var _ providers.Provider = (*Provider)(nil)

// New returns the adapter. Workstream A extends the signature (config, client).
func New() *Provider { return &Provider{} }

var errStub = fmt.Errorf("%w: %w", providers.ErrPermanent, ErrNotImplemented)

// Discover lists users, groups, roles, policies and their edges with tags.
func (*Provider) Discover(context.Context, providers.Scope) ([]providers.Resource, error) {
	return nil, errStub
}

// Inspect reads one edge back.
func (*Provider) Inspect(context.Context, providers.Target) (providers.ObservedState, error) {
	return providers.ObservedState{}, errStub
}

// Plan builds the exact diff and rollback.
func (*Provider) Plan(context.Context, providers.ApprovedRequest, providers.ObservedState) (providers.Plan, error) {
	return providers.Plan{}, errStub
}

// Preflight re-reads the target before Apply.
func (*Provider) Preflight(context.Context, providers.Plan) (providers.Evidence, error) {
	return providers.Evidence{}, errStub
}

// Apply performs one APPLY operation.
func (*Provider) Apply(context.Context, providers.Operation) (providers.OperationResult, error) {
	return providers.OperationResult{}, errStub
}

// VerifyApply reads back an APPLY.
func (*Provider) VerifyApply(context.Context, providers.Operation) (providers.Verification, error) {
	return providers.Verification{}, errStub
}

// Revoke performs one REVOKE operation on a broker-owned edge.
func (*Provider) Revoke(context.Context, providers.Operation) (providers.OperationResult, error) {
	return providers.OperationResult{}, errStub
}

// VerifyRevoke reads back a REVOKE.
func (*Provider) VerifyRevoke(context.Context, providers.Operation) (providers.Verification, error) {
	return providers.Verification{}, errStub
}

// CancelInvitation is never needed: IAM has no invitations.
func (*Provider) CancelInvitation(context.Context, providers.Operation, string) (providers.OperationResult, error) {
	return providers.OperationResult{}, errStub
}

// Reconcile compares broker-owned edges with live state (read-only).
func (*Provider) Reconcile(context.Context, providers.Scope) ([]providers.Difference, error) {
	return nil, errStub
}
