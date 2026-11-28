package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// ReviewBuilder builds the IAM review the approver acknowledges
// (awsiam.BuildReview; tests substitute a deterministic fake).
type ReviewBuilder func(awsiam.ReviewInput) (iampolicy.Review, error)

// iamLimits bound the caller's IAM detail (api/openapi.yaml IAMEntitlement).
const (
	maxPolicyDocument  = 20000
	maxRequestedItems  = 100
	maxRequestedAction = 256
	maxRequestedARN    = 2048
)

func validIAMDetail(e *domain.IAMEntitlement) error {
	bad := func(msg string) error { return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "%s", msg) }
	switch {
	case e == nil:
		return nil
	case len(e.PolicyDocument) > maxPolicyDocument:
		return bad("entitlement.iam.policy_document too long")
	case len(e.RequestedActions) > maxRequestedItems || len(e.RequestedResources) > maxRequestedItems:
		return bad("too many requested actions or resources")
	}
	for _, a := range e.RequestedActions {
		if a == "" || len(a) > maxRequestedAction {
			return bad("requested_actions entries must be 1-256 characters")
		}
	}
	for _, r := range e.RequestedResources {
		if r == "" || len(r) > maxRequestedARN {
			return bad("requested_resources entries must be 1-2048 characters")
		}
	}
	return nil
}

func outOfScope(format string, args ...any) error {
	return errf(http.StatusForbidden, domain.ErrCodeOutOfScope, format, args...)
}

// iamReview runs the IAM hard checks for an aws edge (IAM-006, ID-003) and
// builds its review from stored discovery metadata: the edge must be
// requestable in an approved account scope, the entitlement must be the
// edge's, a custom document must hash to the edge, and the beneficiary's
// active mapping must be the edge's user with the discovered unique ID. Every
// refusal happens before policy and stores nothing.
func (s *server) iamReview(ctx context.Context, q *db.Queries, edgeKey string, ent domain.Entitlement, beneficiary uuid.UUID) (iampolicy.Review, error) {
	edge, err := awsiam.ParseEdgeKey(edgeKey)
	if err != nil {
		return iampolicy.Review{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "edge_key is not an AWS IAM edge")
	}
	if !edge.Requestable() {
		return iampolicy.Review{}, outOfScope("this IAM edge is outside LeaseGate's authority (group/role policy attachment)")
	}
	if kind, perm := edge.Entitlement(); ent.Kind != kind || ent.Permission != perm {
		return iampolicy.Review{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "entitlement for this edge must be %s/%s", kind, perm)
	}
	if err := validIAMDetail(ent.IAM); err != nil {
		return iampolicy.Review{}, err
	}
	hasDoc := ent.IAM != nil && ent.IAM.PolicyDocument != ""
	switch {
	case edge.Kind == awsiam.EdgeCustomPolicy && !hasDoc:
		return iampolicy.Review{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "iam_custom_policy needs entitlement.iam.policy_document")
	case edge.Kind != awsiam.EdgeCustomPolicy && hasDoc:
		return iampolicy.Review{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "policy_document is only for iam_custom_policy")
	case hasDoc:
		doc, err := iampolicy.Parse(ent.IAM.PolicyDocument)
		if err != nil {
			return iampolicy.Review{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "policy_document: %v", err)
		}
		if doc.Hash != "sha256:"+edge.DocumentHash {
			return iampolicy.Review{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "edge_key does not match the policy document hash")
		}
	}
	if _, err := q.ApprovedScope(ctx, db.ApprovedScopeParams{Provider: "aws", ScopeKey: edge.Account}); errors.Is(err, pgx.ErrNoRows) {
		return iampolicy.Review{}, outOfScope("AWS account is not an approved scope")
	} else if err != nil {
		return iampolicy.Review{}, err
	}
	m, err := q.ActiveMapping(ctx, db.ActiveMappingParams{IdentityID: beneficiary, Provider: "aws"})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return iampolicy.Review{}, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "the beneficiary has no active AWS identity mapping")
	case err != nil:
		return iampolicy.Review{}, err
	case m.ProviderPrincipalName == nil || *m.ProviderPrincipalName != edge.UserKey():
		return iampolicy.Review{}, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "the edge's IAM user is not the beneficiary's mapped principal")
	}
	user, ids, _, err := resourceByKey(ctx, q, edge.UserKey())
	if err != nil {
		return iampolicy.Review{}, err
	}
	if user == nil || ids[awsiam.IDUniqueID] != m.ProviderPrincipalID {
		// A recreated same-name user is a different principal (ID-003).
		return iampolicy.Review{}, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "the mapped IAM user is no longer the discovered principal")
	}
	in := awsiam.ReviewInput{Edge: edge, Entitlement: ent, PolicyDocuments: map[string]string{},
		PrincipalARN: ids[awsiam.IDARN], PrincipalUniqueID: m.ProviderPrincipalID}
	if err := s.reviewEvidence(ctx, q, edge, &in); err != nil {
		return iampolicy.Review{}, err
	}
	rv, err := s.d.BuildReview(in)
	if err != nil {
		s.d.Logger.WarnContext(ctx, "api: IAM review unavailable", "error_class", observability.ErrClass(err))
		return iampolicy.Review{}, errf(http.StatusServiceUnavailable, domain.ErrCodePolicyEvaluationError, "the IAM review could not be built")
	}
	if rv.Trust != nil && rv.Trust.Verdict == iampolicy.TrustOutOfScope {
		return iampolicy.Review{}, outOfScope("the role's trust policy is outside LeaseGate's authority")
	}
	return rv, nil
}

// reviewEvidence fills the policy documents, trust and session limit the
// review is built from, read from discovery metadata (resources.metadata).
func (s *server) reviewEvidence(ctx context.Context, q *db.Queries, e awsiam.Edge, in *awsiam.ReviewInput) error {
	addPolicy := func(arn string) error {
		key := awsiam.PolicyKey(e.Account, arn)
		_, _, meta, err := resourceByKey(ctx, q, key)
		if doc := meta[awsiam.MetaPolicyDocument]; err == nil && doc != "" {
			in.PolicyDocuments[key] = doc
		}
		return err
	}
	switch e.Kind {
	case awsiam.EdgeUserPolicy:
		return addPolicy(e.PolicyARN)
	case awsiam.EdgeGroupMember:
		group := awsiam.GroupKey(e.Account, e.Group)
		edges, err := q.EdgesWithPrefix(ctx, "aws/"+e.Account+"/iam/"+string(awsiam.EdgeGroupPolicy)+"/"+e.Group+"/")
		if err != nil {
			return err
		}
		for _, row := range edges {
			if ge, err := awsiam.ParseEdgeKey(row.Key); err == nil && ge.Group == e.Group {
				if err := addPolicy(ge.PolicyARN); err != nil {
					return err
				}
			}
		}
		_, _, meta, err := resourceByKey(ctx, q, group)
		if err != nil {
			return err
		}
		if raw := meta[awsiam.MetaInlinePolicies]; raw != "" {
			var inline map[string]string
			if err := json.Unmarshal([]byte(raw), &inline); err != nil {
				return err
			}
			for name, doc := range inline {
				in.PolicyDocuments[awsiam.InlineSourceKey(group, name)] = doc
			}
		}
	case awsiam.EdgeRoleAssume:
		_, ids, meta, err := resourceByKey(ctx, q, awsiam.RoleKey(e.Account, e.Role))
		if err != nil {
			return err
		}
		in.RoleARN = ids[awsiam.IDARN] // the worker's Provider.Review uses the live ARN: a pathed role must match
		in.TrustPolicy = meta[awsiam.MetaTrustPolicy]
		in.RoleMaxSessionSeconds, _ = strconv.ParseInt(meta[awsiam.MetaMaxSessionSeconds], 10, 64) // 0 = unknown: worst case
	}
	return nil
}

// resourceByKey loads an active resource's provider_ids and metadata; a
// missing row is (nil, nil, nil, nil).
func resourceByKey(ctx context.Context, q *db.Queries, key string) (*db.Resource, map[string]string, map[string]string, error) {
	r, err := q.ResourceRow(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, map[string]string{}, map[string]string{}, nil
	} else if err != nil {
		return nil, nil, nil, err
	}
	ids, meta := map[string]string{}, map[string]string{}
	if err := json.Unmarshal(r.ProviderIds, &ids); err != nil {
		return nil, nil, nil, err
	}
	if err := json.Unmarshal(r.Metadata, &meta); err != nil {
		return nil, nil, nil, err
	}
	return &r, ids, meta, nil
}

// iamRequestEdge is the requestable edge that grants targetKey (a policy,
// group or role) to the mapped IAM user userKey in the same account, and the
// entitlement it needs. ok is false for any other pair.
func iamRequestEdge(targetKey, userKey string) (string, domain.Entitlement, bool) {
	acct, t, id, err := awsiam.ParseResourceKey(targetKey)
	uacct, ut, user, uerr := awsiam.ParseResourceKey(userKey)
	if err != nil || uerr != nil || acct != uacct || ut != awsiam.TypeUser {
		return "", domain.Entitlement{}, false
	}
	e := awsiam.Edge{Account: acct, User: user}
	switch t {
	case awsiam.TypePolicy:
		e.Kind, e.PolicyARN = awsiam.EdgeUserPolicy, id
	case awsiam.TypeGroup:
		e.Kind, e.Group = awsiam.EdgeGroupMember, id
	case awsiam.TypeRole:
		e.Kind, e.Role = awsiam.EdgeRoleAssume, id
	default:
		return "", domain.Entitlement{}, false
	}
	kind, perm := e.Entitlement()
	return e.Key(), domain.Entitlement{Kind: kind, Permission: perm}, true
}

// awsPrincipal is the active aws mapping's user key for identity, or "".
func awsPrincipal(ctx context.Context, q *db.Queries, identity uuid.UUID) (string, error) {
	m, err := q.ActiveMapping(ctx, db.ActiveMappingParams{IdentityID: identity, Provider: "aws"})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", nil
	case err != nil:
		return "", err
	case m.ProviderPrincipalName == nil:
		return "", nil
	}
	return *m.ProviderPrincipalName, nil
}

// readBeneficiary is the identity a read is for: the caller, or (admin only)
// ?beneficiary_id.
func readBeneficiary(r *http.Request, p session.Principal) (uuid.UUID, error) {
	v := r.URL.Query().Get("beneficiary_id")
	if v == "" {
		return p.IdentityID, nil
	}
	id, err := uuid.Parse(v)
	switch {
	case err != nil:
		return uuid.Nil, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "beneficiary_id must be a UUID")
	case id != p.IdentityID && !p.Has(domain.RoleAdmin):
		return uuid.Nil, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "beneficiary_id needs the admin role")
	}
	return id, nil
}

// residualView is the grant's STS/propagation residual (IAM-005, T-08).
type residualView struct {
	iampolicy.Residual
	Until *string `json:"until,omitempty"`
}

// worstResidual is disclosed whenever a grant's review cannot be rebuilt.
var worstResidual = iampolicy.Residual{Kind: iampolicy.ResidualSTSSession, MaxSeconds: iampolicy.MaxSTSSessionSeconds,
	Note: "review unavailable; sessions issued before the revoke may stay valid up to the 12 h STS maximum"}

// activeResidual is disclosed for a grant that was ever active without a
// persisted bound (activated before grants.residual_kind existed).
var activeResidual = iampolicy.Residual{Kind: iampolicy.ResidualSTSSession, MaxSeconds: iampolicy.MaxSTSSessionSeconds,
	Note: "conservative bound: permissions or role session limits may have changed while the grant was active; " +
		"STS sessions issued before the revoke may stay valid up to 12 h; LeaseGate never invalidates sessions"}

// persistedResidualNote accompanies the per-grant bound recorded at activation.
const persistedResidualNote = "bound recorded from the approved IAM review when the grant activated; " +
	"LeaseGate never invalidates STS sessions issued before the revoke"

func isAWS(provider string) bool { return provider == string(domain.ProviderAWS) }
