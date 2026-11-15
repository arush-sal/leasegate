package github

import (
	"context"
	"fmt"

	"github.com/arush-sal/leasegate/internal/providers"
)

// errNotImplemented: the Phase 4 stub refuses everything (deny by default)
// until workstream A lands the adapter.
var errNotImplemented = fmt.Errorf("%w: github adapter not implemented", providers.ErrPermanent)

// Provider is the GitHub App adapter. Stub: every call is a permanent refusal.
type Provider struct{}

var _ providers.Provider = (*Provider)(nil)

// Discover implements providers.Provider.
func (*Provider) Discover(context.Context, providers.Scope) ([]providers.Resource, error) {
	return nil, errNotImplemented
}

// Inspect implements providers.Provider.
func (*Provider) Inspect(context.Context, providers.Target) (providers.ObservedState, error) {
	return providers.ObservedState{}, errNotImplemented
}

// Plan implements providers.Provider.
func (*Provider) Plan(context.Context, providers.ApprovedRequest, providers.ObservedState) (providers.Plan, error) {
	return providers.Plan{}, errNotImplemented
}

// Preflight implements providers.Provider.
func (*Provider) Preflight(context.Context, providers.Plan) (providers.Evidence, error) {
	return providers.Evidence{}, errNotImplemented
}

// Apply implements providers.Provider.
func (*Provider) Apply(context.Context, providers.Operation) (providers.OperationResult, error) {
	return providers.OperationResult{}, errNotImplemented
}

// VerifyApply implements providers.Provider.
func (*Provider) VerifyApply(context.Context, providers.Operation) (providers.Verification, error) {
	return providers.Verification{}, errNotImplemented
}

// Revoke implements providers.Provider.
func (*Provider) Revoke(context.Context, providers.Operation) (providers.OperationResult, error) {
	return providers.OperationResult{}, errNotImplemented
}

// VerifyRevoke implements providers.Provider.
func (*Provider) VerifyRevoke(context.Context, providers.Operation) (providers.Verification, error) {
	return providers.Verification{}, errNotImplemented
}

// CancelInvitation implements providers.Provider.
func (*Provider) CancelInvitation(context.Context, providers.Operation, string) (providers.OperationResult, error) {
	return providers.OperationResult{}, errNotImplemented
}

// Reconcile implements providers.Provider.
func (*Provider) Reconcile(context.Context, providers.Scope) ([]providers.Difference, error) {
	return nil, errNotImplemented
}
