package awsiam

import (
	"errors"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
)

// ErrNotImplemented marks the Phase 2 contract stubs (permanent: never retried).
var ErrNotImplemented = errors.New("awsiam: not implemented")

// ReviewInput is the evidence a review is built from: resources metadata at
// request/approval time (API, workstream B) or live readback at preflight
// (worker, workstream A). Same evidence gives the same Review.Digest.
type ReviewInput struct {
	Edge        Edge
	Entitlement domain.Entitlement
	// PolicyDocuments maps iampolicy.SourceAnalysis.SourceKey to its document:
	// the attached policy (user-policy), or every managed and inline policy of
	// the group (group-member). Unused for iam_custom_policy (the document is
	// Entitlement.IAM.PolicyDocument).
	PolicyDocuments                 map[string]string
	TrustPolicy                     string // iam_role_assume only
	PrincipalARN, PrincipalUniqueID string // the mapped IAM user (ID-003)
	RoleMaxSessionSeconds           int64  // iam_role_assume; 0 = unknown (worst case)
}

// BuildReview returns the exact changes, per-source analyses, trust verdict
// (role assume), STS residual estimate and the digest the approver
// acknowledges. Stub: fails closed with a worst-case residual.
func BuildReview(in ReviewInput) (iampolicy.Review, error) {
	_ = in // stub
	return iampolicy.Review{RequiresAck: true, Residual: iampolicy.Residual{Kind: iampolicy.ResidualSTSSession,
		MaxSeconds: iampolicy.MaxSTSSessionSeconds, Note: "review not implemented; assume the 12 h maximum"}}, ErrNotImplemented
}
