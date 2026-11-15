package jobs

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// PolicyAuthorizer is the production Authorizer: policy.Authorizer's
// AuthorizeProvision (OPA provision entrypoint + Go guard). The requester is
// the actor recorded with the request's server decision, so the worker needs
// no live session; a request without that snapshot fails closed as a policy
// evaluation error.
// ponytail: request-time role snapshot, not a fresh directory lookup (plan risk #2); add one when the worker gets directory creds.
type PolicyAuthorizer struct {
	Store *postgres.Store
	Authz *policy.Authorizer
}

// AuthorizeProvision implements Authorizer.
func (a PolicyAuthorizer) AuthorizeProvision(ctx context.Context, p Provision) (audit.DecisionRecord, error) {
	row, err := db.New(a.Store.Pool).RequestDecisionInput(ctx, p.RequestID)
	var in policy.Input
	if err == nil {
		err = json.Unmarshal(row.InputEvidence, &in)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = errors.New("request has no recorded server decision")
		}
		err = fmt.Errorf("%w: requester snapshot: %w", policy.ErrPolicyError, err)
		return denyRecord("DENY_POLICY_ERROR", "PASS", p.Snapshot, nil, err.Error()), err
	}
	d, _, err := a.Authz.AuthorizeProvision(ctx, in.Actor, policy.Provision{
		GrantID: p.GrantID.String(), RequestID: p.RequestID.String(), Beneficiary: in.Beneficiary,
		RequiredApprovers: row.RequiredApprovers, Provider: string(p.Provider), ResourceKeys: p.ResourceKeys, EdgeKey: p.EdgeKey,
		Entitlement: policy.Entitlement{Kind: p.Entitlement.Kind, Permission: p.Entitlement.Permission, IAM: p.Entitlement.IAM,
			EKS: p.Entitlement.EKS},
		ApprovedDurationSeconds: p.DurationSeconds, RequestedDurationSeconds: row.DurationSeconds,
		Emergency: p.Emergency, Reason: p.Reason, Share: p.Share, IAM: p.IAM,
	})
	return d.Record(&p.RequesterID, err), err
}
