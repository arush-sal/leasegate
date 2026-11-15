package awsiam

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
)

// ErrNotImplemented marks an operation IAM does not have (invitations).
var ErrNotImplemented = errors.New("awsiam: not implemented")

// Review change operations (iampolicy.Change.Operation).
const (
	OpAttachUserPolicy      = "ATTACH_USER_POLICY"
	OpAddUserToGroup        = "ADD_USER_TO_GROUP"
	OpCreateAndAttachPolicy = "CREATE_AND_ATTACH_POLICY"
)

// ReviewInput is the evidence a review is built from: resources metadata at
// request/approval time (API, workstream B) or live readback at preflight
// (worker, Provider.Review). Same evidence gives the same Review.Digest.
type ReviewInput struct {
	Edge        Edge
	Entitlement domain.Entitlement
	// PolicyDocuments maps iampolicy.SourceAnalysis.SourceKey to its document:
	// the attached policy (user-policy, key PolicyKey), or every managed
	// (PolicyKey) and inline (InlineSourceKey) policy of the group
	// (group-member). Unused for iam_custom_policy and iam_role_assume.
	PolicyDocuments                 map[string]string
	TrustPolicy                     string // iam_role_assume only
	PrincipalARN, PrincipalUniqueID string // the mapped IAM user (ID-003)
	RoleMaxSessionSeconds           int64  // iam_role_assume; 0 = unknown (worst case)
	// RoleARN is the role's discovered ARN (provider_ids arn), iam_role_assume
	// only: the broker policy allows sts:AssumeRole on exactly this ARN. Empty
	// assumes path "/" (a pathed role then gets a different digest and blocks).
	RoleARN string
}

// InlineSourceKey is the SourceKey of an inline policy of a group, user or role.
func InlineSourceKey(ownerKey, name string) string { return ownerKey + "#inline/" + name }

// BrokerPolicyARN is the deterministic ARN of the broker-owned policy for a
// user-custom-policy or user-assume edge and the mapped user's unique ID:
// path PolicyPath, name PolicyNamePrefix + 16 hex of the edge's content hash
// (the document hash; for user-assume the role key hash, so the policy is
// still found if the role is deleted) + "-" + 8 hex of the unique ID hash.
func BrokerPolicyARN(e Edge, uniqueID string) string {
	content := e.DocumentHash
	if e.Kind == EdgeRoleAssume {
		content = fmt.Sprintf("%x", sha256.Sum256([]byte(RoleKey(e.Account, e.Role))))
	}
	uid := fmt.Sprintf("%x", sha256.Sum256([]byte(uniqueID)))
	return "arn:aws:iam::" + e.Account + ":policy" + PolicyPath + PolicyNamePrefix + content[:16] + "-" + uid[:8]
}

// AssumeDocument is the canonical broker policy allowing sts:AssumeRole on roleARN.
func AssumeDocument(roleARN string) (iampolicy.Document, error) {
	return iampolicy.Parse(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":` +
		quote(roleARN) + `}]}`)
}

func quote(s string) string { return fmt.Sprintf("%q", s) } // ARNs are printable ASCII: Go and JSON quoting agree

// roleARN is in.RoleARN or the root-path fallback.
func (in ReviewInput) roleARN() string {
	if in.RoleARN != "" {
		return in.RoleARN
	}
	return "arn:aws:iam::" + in.Edge.Account + ":role/" + in.Edge.Role
}

// customDocument parses the entitlement's document and checks it is the one
// the edge key names.
func customDocument(e Edge, ent domain.Entitlement) (iampolicy.Document, error) {
	if ent.IAM == nil || ent.IAM.PolicyDocument == "" {
		return iampolicy.Document{}, errors.New("awsiam: iam_custom_policy needs entitlement.iam.policy_document")
	}
	d, err := iampolicy.Parse(ent.IAM.PolicyDocument)
	if err != nil {
		return d, err
	}
	if d.Hash != "sha256:"+e.DocumentHash {
		return d, fmt.Errorf("awsiam: document hash %s does not match edge %s", d.Hash, e.Key())
	}
	return d, nil
}

func checkEntitlement(e Edge, ent domain.Entitlement) error {
	kind, perm := e.Entitlement()
	switch {
	case kind == "":
		return fmt.Errorf("awsiam: edge kind %s is not requestable (matrix I6)", e.Kind)
	case ent.Kind != kind || ent.Permission != perm:
		return fmt.Errorf("awsiam: entitlement %s/%s does not match edge kind %s (%s/%s)", ent.Kind, ent.Permission, e.Kind, kind, perm)
	}
	return nil
}

// BuildReview returns the exact changes, per-source analyses, trust verdict
// (role assume), STS residual estimate and the digest the approver
// acknowledges. On error it returns a review that fails closed (RequiresAck,
// worst-case residual).
func BuildReview(in ReviewInput) (iampolicy.Review, error) {
	r, err := buildReview(in)
	if err != nil {
		return iampolicy.Review{RequiresAck: true, Residual: iampolicy.Residual{Kind: iampolicy.ResidualSTSSession,
			MaxSeconds: iampolicy.MaxSTSSessionSeconds, Note: "review unavailable; assume the 12 h maximum"}}, err
	}
	return r, nil
}

func buildReview(in ReviewInput) (iampolicy.Review, error) {
	e := in.Edge
	if err := checkEntitlement(e, in.Entitlement); err != nil {
		return iampolicy.Review{}, err
	}
	var req *iampolicy.Requested
	if i := in.Entitlement.IAM; i != nil && (len(i.RequestedActions) > 0 || len(i.RequestedResources) > 0) {
		req = &iampolicy.Requested{Actions: i.RequestedActions, Resources: i.RequestedResources}
	}
	analyze := func(key, doc string) iampolicy.SourceAnalysis {
		d, _ := iampolicy.Parse(doc) // unparsable or missing => no statements => UNVERIFIED_SCOPE
		return iampolicy.SourceAnalysis{SourceKey: key, Analysis: iampolicy.Analyze(d, req)}
	}
	user := e.UserKey()
	r := iampolicy.Review{}
	switch e.Kind {
	case EdgeUserPolicy:
		pk := PolicyKey(e.Account, e.PolicyARN)
		r.Changes = []iampolicy.Change{{Operation: OpAttachUserPolicy, PrincipalKey: user, TargetKey: pk}}
		r.Analyses = []iampolicy.SourceAnalysis{analyze(pk, in.PolicyDocuments[pk])}
	case EdgeGroupMember:
		r.Changes = []iampolicy.Change{{Operation: OpAddUserToGroup, PrincipalKey: user, TargetKey: GroupKey(e.Account, e.Group)}}
		for _, k := range slices.Sorted(maps.Keys(in.PolicyDocuments)) {
			r.Analyses = append(r.Analyses, analyze(k, in.PolicyDocuments[k]))
		}
	case EdgeCustomPolicy:
		d, err := customDocument(e, in.Entitlement)
		if err != nil {
			return r, err
		}
		pk := PolicyKey(e.Account, BrokerPolicyARN(e, in.PrincipalUniqueID))
		r.Changes = []iampolicy.Change{{Operation: OpCreateAndAttachPolicy, PrincipalKey: user, TargetKey: pk, PolicyDocument: d.Canonical}}
		r.Analyses = []iampolicy.SourceAnalysis{{SourceKey: pk, Analysis: iampolicy.Analyze(d, req)}}
	case EdgeRoleAssume:
		d, err := AssumeDocument(in.roleARN())
		if err != nil {
			return r, err
		}
		pk := PolicyKey(e.Account, BrokerPolicyARN(e, in.PrincipalUniqueID))
		r.Changes = []iampolicy.Change{{Operation: OpCreateAndAttachPolicy, PrincipalKey: user, TargetKey: RoleKey(e.Account, e.Role),
			PolicyDocument: d.Canonical}}
		r.Analyses = []iampolicy.SourceAnalysis{{SourceKey: pk, Analysis: iampolicy.Analyze(d, nil)}}
		t, _ := iampolicy.AnalyzeTrust(in.TrustPolicy, e.Account, in.PrincipalARN, in.PrincipalUniqueID) // error => UNVERIFIED
		r.Trust = &t
	}
	if r.Analyses == nil {
		r.Analyses = []iampolicy.SourceAnalysis{}
	}
	r.Residual = residual(r, in.RoleMaxSessionSeconds)
	for _, a := range r.Analyses {
		r.RequiresAck = r.RequiresAck || a.Analysis.RequiresAck
	}
	r.RequiresAck = r.RequiresAck || (r.Trust != nil && r.Trust.Verdict != iampolicy.TrustDelegatesToAccount)
	r.Digest = digest(r)
	return r, nil
}

// residual estimates exposure after a verified revoke (IAM-005, T-08):
// LeaseGate never invalidates STS sessions, so sessions issued before the
// revoke may outlive it by the role's maximum session duration.
func residual(r iampolicy.Review, maxSession int64) iampolicy.Residual {
	if r.Trust != nil {
		if maxSession <= 0 {
			maxSession = iampolicy.MaxSTSSessionSeconds
		}
		return iampolicy.Residual{Kind: iampolicy.ResidualSTSSession, MaxSeconds: maxSession, Note: fmt.Sprintf(
			"assignment removal is verified; role sessions issued before it may stay valid up to %d s (role MaxSessionDuration; "+
				"role chaining 1 h); LeaseGate never invalidates sessions", maxSession)}
	}
	sts := iampolicy.Residual{Kind: iampolicy.ResidualSTSSession, MaxSeconds: iampolicy.MaxSTSSessionSeconds,
		Note: "the policy may allow sts:AssumeRole: role sessions issued before revocation may stay valid up to 12 h"}
	for _, a := range r.Analyses {
		// NotAction (Allow) can permit sts:AssumeRole without naming it: uncertain is worst case.
		if slices.ContainsFunc(a.Analysis.Warnings, func(w iampolicy.Warning) bool { return w.Code == iampolicy.WarnNotAction }) {
			return sts
		}
		for _, s := range a.Analysis.Services {
			if slices.ContainsFunc(s.Actions, func(p string) bool { return glob(p, "sts:assumerole") }) {
				return sts
			}
		}
	}
	return iampolicy.Residual{Kind: iampolicy.ResidualPropagation, Note: "user-direct access ends with the verified removal plus " +
		"IAM propagation; any residual beyond propagation is UNVERIFIED"}
}

// glob matches an IAM action pattern (lower case, * and ?) against s.
func glob(p, s string) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for i := len(s); i >= 0; i-- {
				if glob(p[1:], s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if s == "" {
				return false
			}
		default:
			if s == "" || s[0] != p[0] {
				return false
			}
		}
		p, s = p[1:], s[1:]
	}
	return s == ""
}

func digest(r iampolicy.Review) string {
	r.Digest = ""
	return hashJSON(r)
}
