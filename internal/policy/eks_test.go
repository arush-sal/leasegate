package policy_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

const (
	eksCluster  = "aws/111122223333/eks/us-east-1/prod"
	eksUserEdge = eksCluster + "/entry/arn:aws:iam::111122223333:user/alice/assoc/arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
	eksAdmin    = eksCluster + "/entry/arn:aws:iam::111122223333:user/alice/assoc/arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
)

func eksStore() memStore {
	s := safeStore()
	for _, k := range []string{eksCluster, awsUser, eksUserEdge, eksAdmin} {
		s.evidence[k] = ev(guard.ConfirmedNonTerraform, time.Hour)
	}
	s.parents[eksUserEdge] = []string{eksCluster, awsUser}
	s.parents[eksAdmin] = []string{eksCluster, awsUser}
	return s
}

func eksRequest(perm string, ns ...string) policy.Request {
	ent := policy.Entitlement{Kind: "eks_access_policy_association", Permission: perm}
	if ns != nil {
		ent.EKS = &domain.EKSEntitlement{Namespaces: ns}
	}
	return policy.Request{Action: policy.ActionRequestCreate, Provider: "eks", ResourceKeys: []string{eksCluster, awsUser},
		EdgeKey: eksUserEdge, Entitlement: ent, DurationSeconds: 3600, Reason: "debug pods"}
}

// Input schema 4 carries entitlement.eks; Rego and the Go hard check both
// require the EKS kind with an exact, bounded scope (EKS-001, OPA).
func TestEKSRequestPolicy(t *testing.T) {
	bundled := authorizer(t, load(t, policies.Bundle), eksStore())
	allow := authorizer(t, load(t, bundle(allowAll)), eksStore())
	many := make([]string, 26)
	for i := range many {
		many[i] = "ns" + string(rune('a'+i))
	}
	adminActor := policy.Actor{GoogleSub: "sub-requester-1", Roles: []string{"requester", "admin"}, GroupsVerifiedAt: now}
	for _, tc := range []struct {
		name  string
		a     *policy.Authorizer
		actor policy.Actor
		req   policy.Request
		want  error
	}{
		{name: "cluster scope", a: bundled, actor: requester, req: eksRequest("cluster")},
		{name: "namespace scope", a: bundled, actor: requester, req: eksRequest("namespace", "dev", "qa")},
		{name: "namespace scope without namespaces", a: bundled, actor: requester, req: eksRequest("namespace"), want: policy.ErrEKSEntitlement},
		{name: "cluster scope with namespaces", a: bundled, actor: requester, req: eksRequest("cluster", "dev"), want: policy.ErrEKSEntitlement},
		{name: "too many namespaces, allow-all policy", a: allow, actor: requester, req: eksRequest("namespace", many...), want: policy.ErrEKSEntitlement},
		{name: "wildcard namespace, allow-all policy", a: allow, actor: requester, req: eksRequest("namespace", "dev-*"), want: policy.ErrEKSEntitlement},
		{name: "wrong kind, allow-all policy", a: allow, actor: requester, want: policy.ErrEKSEntitlement,
			req: withReq(eksRequest("cluster"), func(r *policy.Request) { r.Entitlement.Kind = "iam_user_policy" })},
		{name: "iam detail on eks, allow-all policy", a: allow, actor: requester, want: policy.ErrEKSEntitlement,
			req: withReq(eksRequest("cluster"), func(r *policy.Request) { r.Entitlement.IAM = &domain.IAMEntitlement{} })},
		{name: "unknown scope type", a: bundled, actor: requester, req: eksRequest("everything"), want: policy.ErrPolicyDenied},
		{name: "over eks maximum", a: bundled, actor: requester, want: policy.ErrPolicyDenied,
			req: withReq(eksRequest("cluster"), func(r *policy.Request) { r.DurationSeconds = 43201 })},
		{name: "cluster admin at cluster scope by requester", a: bundled, actor: requester, want: policy.ErrPolicyDenied,
			req: withReq(eksRequest("cluster"), func(r *policy.Request) { r.EdgeKey = eksAdmin })},
		{name: "cluster admin at cluster scope by admin", a: bundled, actor: adminActor,
			req: withReq(eksRequest("cluster"), func(r *policy.Request) { r.EdgeKey = eksAdmin })},
		{name: "cluster admin at namespace scope", a: bundled, actor: requester,
			req: withReq(eksRequest("namespace", "dev"), func(r *policy.Request) { r.EdgeKey = eksAdmin })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := tc.a.Authorize(context.Background(), tc.actor, tc.req)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v (%v)", err, tc.want, d.Reasons)
			}
		})
	}
}

// The approval and provision paths apply the same Go hard check.
func TestEKSHardCheckOnApprovalAndProvision(t *testing.T) {
	a := authorizer(t, load(t, bundle(allowAll)), eksStore())
	bad := policy.Entitlement{Kind: "eks_access_policy_association", Permission: "namespace"}
	_, err := a.AuthorizeApproval(context.Background(), approver, policy.Approval{Action: policy.ActionApprovalApprove,
		RequesterSub: "sub-requester-1", BeneficiarySub: "sub-requester-1", Provider: "eks", ResourceKeys: []string{eksCluster, awsUser},
		EdgeKey: eksUserEdge, Entitlement: bad, RequestedDurationSeconds: 3600, ApprovedDurationSeconds: 3600})
	if !errors.Is(err, policy.ErrEKSEntitlement) {
		t.Fatalf("approval err = %v", err)
	}
	_, _, err = a.AuthorizeProvision(context.Background(), requester, policy.Provision{Provider: "eks",
		ResourceKeys: []string{eksCluster, awsUser}, EdgeKey: eksUserEdge, Entitlement: bad, ApprovedDurationSeconds: 3600,
		RequestedDurationSeconds: 3600})
	if !errors.Is(err, policy.ErrEKSEntitlement) {
		t.Fatalf("provision err = %v", err)
	}
}

func TestEKSConfiguration(t *testing.T) {
	a := authorizer(t, load(t, policies.Bundle), safeStore())
	for _, tc := range []struct {
		name string
		cfg  policy.Configuration
		want error
	}{
		{name: "register eks cluster", cfg: policy.Configuration{Action: policy.ActionScopeRegister, Provider: "eks", TargetKey: eksCluster,
			Setting: "approved", Reason: "sandbox"}},
		{name: "update eks allowlist", cfg: policy.Configuration{Action: policy.ActionEKSAllowlist, Provider: "eks", TargetKey: eksCluster,
			Setting: "allowlist", Reason: "add ns"}},
		{name: "allowlist on aws", want: policy.ErrPolicyDenied, cfg: policy.Configuration{Action: policy.ActionEKSAllowlist,
			Provider: "aws", TargetKey: awsAcct, Setting: "allowlist", Reason: "x"}},
		{name: "map an eks identity", want: policy.ErrPolicyDenied, cfg: policy.Configuration{Action: policy.ActionIdentityMap,
			Provider: "eks", TargetKey: eksCluster, Setting: "active", Reason: "x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := a.AuthorizeConfiguration(context.Background(), admin, tc.cfg)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v (%v)", err, tc.want, d.Reasons)
			}
		})
	}
}
