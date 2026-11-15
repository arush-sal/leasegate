package jobs

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// iamReviewer is the aws adapter's live review (awsiam.Provider.Review).
type iamReviewer interface {
	Review(ctx context.Context, t providers.Target, ent domain.Entitlement) (iampolicy.Review, error)
}

// awsTarget completes an aws target: an edge that does not exist yet has no
// resources row, so its canonical parents come from the key; the principal is
// the beneficiary's mapped IAM unique ID (ID-003), "" without a mapping (the
// adapter then refuses every call).
func awsTarget(ctx context.Context, q *db.Queries, req db.Request, t *providers.Target) error {
	e, err := awsiam.ParseEdgeKey(t.EdgeKey)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPermanent, err)
	}
	if len(t.ResourceKeys) == 0 {
		t.ResourceKeys = e.ParentKeys()
	}
	return mappedPrincipal(ctx, q, req, e.UserKey(), t)
}

// mappedPrincipal sets t.PrincipalID to the IAM unique ID the beneficiary is
// mapped to under the IAM user key ("" without a mapping).
func mappedPrincipal(ctx context.Context, q *db.Queries, req db.Request, key string, t *providers.Target) error {
	m, err := q.AWSPrincipal(ctx, db.AWSPrincipalParams{IdentityID: req.BeneficiaryID, PrincipalKey: &key})
	switch {
	case noRows(err):
		t.PrincipalID = ""
	case err != nil:
		return err
	default:
		t.PrincipalID = m.ProviderPrincipalID
	}
	return nil
}

// awsMapped requires the beneficiary's mapping to the edge's user to be
// active now and to name principal (ID-003). awsTarget also returns a revoked
// mapping (revocation needs it), so every write path checks this first.
func awsMapped(ctx context.Context, q *db.Queries, req db.Request, t providers.Target, principal string) (domain.ReasonCode, error) {
	e, _ := awsiam.ParseEdgeKey(t.EdgeKey) // parsed by awsTarget
	return mappingActive(ctx, q, req, e.UserKey(), principal)
}

// mappingActive requires the beneficiary's mapping to the IAM user key to be
// active now and to name principal (ID-003); shared by the aws and eks hooks.
func mappingActive(ctx context.Context, q *db.Queries, req db.Request, key, principal string) (domain.ReasonCode, error) {
	m, err := q.AWSPrincipal(ctx, db.AWSPrincipalParams{IdentityID: req.BeneficiaryID, PrincipalKey: &key})
	switch {
	case noRows(err) || (err == nil && (m.Status != "active" || principal == "" || m.ProviderPrincipalID != principal)):
		return domain.ReasonExternalPrerequisite, nil // an admin must (re)map the identity
	case err != nil:
		return "", err
	}
	return "", nil
}

// awsPrepare runs before the guard at preflight: the mapping must be active
// now, and the edge gets its resources row so the guard sees its parents.
func (w *Worker) awsPrepare(ctx context.Context, q *db.Queries, req db.Request, t providers.Target) (domain.ReasonCode, error) {
	if reason, err := awsMapped(ctx, q, req, t, t.PrincipalID); reason != "" || err != nil {
		return reason, err
	}
	return "", q.EnsureEdgeResource(ctx, db.EnsureEdgeResourceParams{Provider: string(domain.ProviderAWS), Key: t.EdgeKey,
		ParentKeys: t.ResourceKeys})
}

// awsBeforeApply re-checks, immediately before every APPLY write (retries
// too), what preflight checked: the mapping is active and names the
// principal recorded on the operation, and the live review still equals the
// approved one (Codex P2 H3/H4).
func (w *Worker) awsBeforeApply(ctx context.Context, q *db.Queries, p providers.Provider, t providers.Target, ent domain.Entitlement,
	req db.Request, opRow db.ProviderOperation) (domain.ReasonCode, error) {
	principal, err := postPrincipal(opRow)
	if err != nil {
		return "", err
	}
	if principal != t.PrincipalID {
		return domain.ReasonExternalPrerequisite, nil
	}
	if reason, err := awsMapped(ctx, q, req, t, principal); reason != "" || err != nil {
		return reason, err
	}
	_, reason, err := w.awsReview(ctx, q, p, t, ent, req)
	return reason, err
}

// postPrincipal is the principal recorded on an APPLY operation's expected post-state.
func postPrincipal(opRow db.ProviderOperation) (string, error) {
	var post struct {
		PrincipalID string `json:"principal_id"`
	}
	if err := json.Unmarshal(opRow.ExpectedPost, &post); err != nil {
		return "", fmt.Errorf("jobs: APPLY %s expected post-state: %w", opRow.ID, err)
	}
	return post.PrincipalID, nil
}

// awsBrokerPolicyProtected guards the broker policy of a custom or assume
// edge. Its ARN depends on the principal, so it is not among the edge's
// canonical parents and the guard never sees it (Codex P2 H1). Once
// discovered, a protect tag or an admin EXCLUDED selection forbids detaching
// it, deleting its versions or deleting it; never discovered is our own fresh
// policy (broker ownership is still checked by the adapter). denied is the
// guard-style refusal; err is a read failure (retried).
func awsBrokerPolicyProtected(ctx context.Context, q *db.Queries, t providers.Target) (denied, err error) {
	e, err := awsiam.ParseEdgeKey(t.EdgeKey)
	if err != nil || (e.Kind != awsiam.EdgeCustomPolicy && e.Kind != awsiam.EdgeRoleAssume) {
		return nil, nil
	}
	key := awsiam.PolicyKey(e.Account, awsiam.BrokerPolicyARN(e, t.PrincipalID))
	r, err := q.OwnershipEvidence(ctx, key)
	switch {
	case noRows(err):
		return nil, nil
	case err != nil:
		return nil, err
	case r.TagProtected:
		return fmt.Errorf("%w: broker policy %q carries the protect tag", guard.ErrProtectedTerraform, key), nil
	case r.AdminSelection != nil && *r.AdminSelection == "EXCLUDED":
		return fmt.Errorf("%w: broker policy %q is admin-excluded", guard.ErrOwnershipUnknown, key), nil
	}
	return nil, nil
}

// awsReview rebuilds the IAM review from live readback and binds it to the
// approval (IAM-003, T-07): the approver's digest must equal it, and a review
// that requires acknowledgment must have been acknowledged. Any difference
// is SCOPE_CONFLICT: the evidence changed after approval.
func (w *Worker) awsReview(ctx context.Context, q *db.Queries, p providers.Provider, t providers.Target, ent domain.Entitlement,
	req db.Request) (*policy.IAMContext, domain.ReasonCode, error) {
	r, ok := p.(iamReviewer)
	if !ok {
		return nil, domain.ReasonProviderUnavailable, nil
	}
	rev, err := r.Review(ctx, t, ent)
	switch {
	case errors.Is(err, ErrPermanent):
		return nil, domain.ReasonExternalPrerequisite, nil
	case err != nil:
		return nil, "", err
	}
	a, err := q.GetApprovalByRequest(ctx, req.ID)
	switch {
	case noRows(err):
		return nil, domain.ReasonScopeConflict, nil
	case err != nil:
		return nil, "", err
	case a.Decision != "APPROVE" || a.IamReviewDigest == nil || *a.IamReviewDigest != rev.Digest:
		return nil, domain.ReasonScopeConflict, nil
	case rev.RequiresAck && !a.BroaderScopeAcknowledged:
		return nil, domain.ReasonScopeConflict, nil
	}
	return &policy.IAMContext{Review: rev, Acknowledged: a.BroaderScopeAcknowledged}, "", nil
}
