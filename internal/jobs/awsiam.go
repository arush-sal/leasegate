package jobs

import (
	"context"
	"errors"
	"fmt"

	"github.com/arush-sal/leasegate/internal/domain"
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
	key := e.UserKey()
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

// awsPrepare runs before the guard at preflight: the mapping must be active
// now, and the edge gets its resources row so the guard sees its parents.
func (w *Worker) awsPrepare(ctx context.Context, q *db.Queries, req db.Request, t providers.Target) (domain.ReasonCode, error) {
	e, _ := awsiam.ParseEdgeKey(t.EdgeKey) // parsed by awsTarget
	key := e.UserKey()
	m, err := q.AWSPrincipal(ctx, db.AWSPrincipalParams{IdentityID: req.BeneficiaryID, PrincipalKey: &key})
	switch {
	case noRows(err) || (err == nil && (m.Status != "active" || m.ProviderPrincipalID != t.PrincipalID)):
		return domain.ReasonExternalPrerequisite, nil // an admin must (re)map the identity
	case err != nil:
		return "", err
	}
	return "", q.EnsureEdgeResource(ctx, db.EnsureEdgeResourceParams{Provider: string(domain.ProviderAWS), Key: t.EdgeKey,
		ParentKeys: t.ResourceKeys})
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
