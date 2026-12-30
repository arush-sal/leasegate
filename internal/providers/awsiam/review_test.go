package awsiam_test

import (
	"context"
	"encoding/json/v2"
	"strconv"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
)

// reviewFromDiscovery builds the ReviewInput the API builds from resources
// rows (discovery metadata): the worker's live review must give the same
// digest for the same account state.
func reviewFromDiscovery(t *testing.T, rs []providers.Resource, edge string, ent domain.Entitlement) awsiam.ReviewInput {
	t.Helper()
	m := byKey(rs)
	e, err := awsiam.ParseEdgeKey(edge)
	if err != nil {
		t.Fatal(err)
	}
	u := m[e.UserKey()]
	in := awsiam.ReviewInput{Edge: e, Entitlement: ent, PolicyDocuments: map[string]string{},
		PrincipalARN: u.ProviderIDs[awsiam.IDARN], PrincipalUniqueID: u.ProviderIDs[awsiam.IDUniqueID]}
	switch e.Kind {
	case awsiam.EdgeUserPolicy:
		k := awsiam.PolicyKey(acct, e.PolicyARN)
		in.PolicyDocuments[k] = m[k].Metadata[awsiam.MetaPolicyDocument]
	case awsiam.EdgeGroupMember:
		gk := awsiam.GroupKey(acct, e.Group)
		for _, r := range rs {
			if ge, err := awsiam.ParseEdgeKey(r.Key); err == nil && ge.Kind == awsiam.EdgeGroupPolicy && ge.Group == e.Group {
				k := awsiam.PolicyKey(acct, ge.PolicyARN)
				in.PolicyDocuments[k] = m[k].Metadata[awsiam.MetaPolicyDocument]
			}
		}
		var inline map[string]string
		if err := json.Unmarshal([]byte(m[gk].Metadata[awsiam.MetaInlinePolicies]), &inline); err != nil {
			t.Fatal(err)
		}
		for name, doc := range inline {
			in.PolicyDocuments[awsiam.InlineSourceKey(gk, name)] = doc
		}
	case awsiam.EdgeRoleAssume:
		r := m[awsiam.RoleKey(acct, e.Role)]
		in.TrustPolicy, in.RoleARN = r.Metadata[awsiam.MetaTrustPolicy], r.ProviderIDs[awsiam.IDARN]
		in.RoleMaxSessionSeconds, _ = strconv.ParseInt(r.Metadata[awsiam.MetaMaxSessionSeconds], 10, 64)
	}
	return in
}

func TestReviewSameEvidenceSameDigest(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	rs, err := providers.DiscoverAll(ctx, x.p, providers.Scope{Provider: domain.ProviderAWS, ScopeKey: acct})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		edge string
		ent  domain.Entitlement
		ack  bool
	}{
		"exact policy":    {userPolicyEdge(x.pol.ARN), entPolicy, false},
		"wildcard policy": {userPolicyEdge(x.ro.ARN), entPolicy, true},
		"group":           {groupEdge, entGroup, true},
		"custom":          {customEdge(t, custom), entCustom, false},
		"assume":          {assumeEdge("Admin"), entAssume, false},
		"service trust":   {assumeEdge("Svc"), entAssume, true},
	} {
		api, err := awsiam.BuildReview(reviewFromDiscovery(t, rs, c.edge, c.ent))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		live, err := x.p.Review(ctx, x.target(c.edge), c.ent)
		if err != nil {
			t.Fatalf("%s: live: %v", name, err)
		}
		if api.Digest != live.Digest || !strings.HasPrefix(api.Digest, "sha256:") {
			t.Errorf("%s: API digest %s != worker digest %s", name, api.Digest, live.Digest)
		}
		if api.RequiresAck != c.ack || len(api.Changes) != 1 {
			t.Errorf("%s: requires_ack %t changes %d, want %t", name, api.RequiresAck, len(api.Changes), c.ack)
		}
	}

	// Evidence change => digest change (the worker blocks SCOPE_CONFLICT).
	before, _ := x.p.Review(ctx, x.target(userPolicyEdge(x.pol.ARN)), entPolicy)
	x.f.AddPolicyVersion(x.pol.ARN, readAll)
	after, _ := x.p.Review(ctx, x.target(userPolicyEdge(x.pol.ARN)), entPolicy)
	if before.Digest == after.Digest {
		t.Fatal("a new default policy version must change the review digest")
	}
}

func TestBuildReview(t *testing.T) {
	e, _ := awsiam.ParseEdgeKey(customEdge(t, custom))
	base := awsiam.ReviewInput{Edge: e, Entitlement: entCustom, PrincipalARN: "arn:aws:iam::" + acct + ":user/alice", PrincipalUniqueID: "AIDAALICE"}
	r, err := awsiam.BuildReview(base)
	if err != nil {
		t.Fatal(err)
	}
	ch := r.Changes[0]
	d, _ := iampolicy.Parse(custom)
	if ch.Operation != awsiam.OpCreateAndAttachPolicy || ch.PrincipalKey != awsiam.UserKey(acct, "alice") || ch.PolicyDocument != d.Canonical ||
		!strings.HasPrefix(ch.TargetKey, awsiam.PolicyKey(acct, "arn:aws:iam::"+acct+":policy"+awsiam.PolicyPath+awsiam.PolicyNamePrefix)) {
		t.Fatalf("change %+v", ch)
	}
	if r.Residual.Kind != iampolicy.ResidualPropagation || r.Trust != nil || len(r.Analyses) != 1 || r.RequiresAck {
		t.Fatalf("review %+v", r)
	}
	again, _ := awsiam.BuildReview(base)
	if again.Digest != r.Digest {
		t.Fatal("digest not deterministic")
	}

	// Guided-builder intent narrower than the document: acknowledgment needed.
	narrow := base
	narrow.Entitlement.IAM = &domain.IAMEntitlement{PolicyDocument: custom, RequestedActions: []string{"s3:GetObject"},
		RequestedResources: []string{"arn:aws:s3:::data"}}
	if n, err := awsiam.BuildReview(narrow); err != nil || !n.RequiresAck || n.Digest == r.Digest {
		t.Fatalf("narrow request: %+v %v", n, err)
	}

	// A policy allowing sts:AssumeRole leaves an STS residual.
	sts := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:*","Resource":"*"}]}`
	se, _ := awsiam.ParseEdgeKey(customEdge(t, sts))
	s := base
	s.Edge, s.Entitlement.IAM = se, &domain.IAMEntitlement{PolicyDocument: sts}
	if sr, err := awsiam.BuildReview(s); err != nil || sr.Residual.Kind != iampolicy.ResidualSTSSession || sr.Residual.MaxSeconds != iampolicy.MaxSTSSessionSeconds {
		t.Fatalf("sts residual %+v %v", sr.Residual, err)
	}
	// NotAction may allow sts:AssumeRole without naming it: worst-case STS window.
	notAct := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}]}`
	ne, _ := awsiam.ParseEdgeKey(customEdge(t, notAct))
	n := base
	n.Edge, n.Entitlement.IAM = ne, &domain.IAMEntitlement{PolicyDocument: notAct}
	if nr, err := awsiam.BuildReview(n); err != nil || nr.Residual.Kind != iampolicy.ResidualSTSSession || nr.Residual.MaxSeconds != iampolicy.MaxSTSSessionSeconds {
		t.Fatalf("NotAction residual %+v %v", nr.Residual, err)
	}

	// Role assume: trust verdict and the role's max session as residual.
	ae, _ := awsiam.ParseEdgeKey(assumeEdge("Admin"))
	a := awsiam.ReviewInput{Edge: ae, Entitlement: entAssume, PrincipalARN: base.PrincipalARN, PrincipalUniqueID: base.PrincipalUniqueID,
		TrustPolicy: trustDoc(`{"AWS":"` + acct + `"}`), RoleARN: "arn:aws:iam::" + acct + ":role/Admin"}
	ar, err := awsiam.BuildReview(a)
	if err != nil || ar.Trust == nil || ar.Trust.Verdict != iampolicy.TrustDelegatesToAccount || ar.Residual.MaxSeconds != iampolicy.MaxSTSSessionSeconds ||
		ar.Residual.Kind != iampolicy.ResidualSTSSession || ar.RequiresAck {
		t.Fatalf("assume review %+v %v (unknown max session => 12 h)", ar, err)
	}
	a.RoleMaxSessionSeconds = 7200
	if ar, _ := awsiam.BuildReview(a); ar.Residual.MaxSeconds != 7200 || !strings.Contains(ar.Residual.Note, "7200") {
		t.Fatalf("residual %+v", ar.Residual)
	}
	a.TrustPolicy = `{`
	if ar, err := awsiam.BuildReview(a); err != nil || ar.Trust.Verdict != iampolicy.TrustUnverified || !ar.RequiresAck {
		t.Fatalf("unparsable trust: %+v %v", ar, err)
	}

	// Errors fail closed with a worst-case residual.
	ge, _ := awsiam.ParseEdgeKey("aws/" + acct + "/iam/group-policy/Devs/arn:aws:iam::aws:policy/ReadOnlyAccess")
	for name, in := range map[string]awsiam.ReviewInput{
		"not requestable": {Edge: ge, Entitlement: entPolicy},
		"kind mismatch":   {Edge: e, Entitlement: entGroup},
		"no document":     {Edge: e, Entitlement: domain.Entitlement{Kind: awsiam.KindCustomPolicy, Permission: awsiam.PermAttach}},
		"other document": {Edge: e, Entitlement: domain.Entitlement{Kind: awsiam.KindCustomPolicy, Permission: awsiam.PermAttach,
			IAM: &domain.IAMEntitlement{PolicyDocument: readS3}}},
	} {
		r, err := awsiam.BuildReview(in)
		if err == nil || !r.RequiresAck || r.Residual.MaxSeconds != iampolicy.MaxSTSSessionSeconds {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	// A user-policy review with no document for the policy is UNVERIFIED_SCOPE.
	ue, _ := awsiam.ParseEdgeKey(userPolicyEdge("arn:aws:iam::aws:policy/ReadOnlyAccess"))
	ur, err := awsiam.BuildReview(awsiam.ReviewInput{Edge: ue, Entitlement: entPolicy})
	if err != nil || !ur.RequiresAck || ur.Analyses[0].Analysis.Warnings[0].Code != iampolicy.WarnUnverifiedScope {
		t.Fatalf("missing document: %+v %v", ur, err)
	}
}
