package policy_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/policy"
)

const (
	awsUser   = "aws/111122223333/iam/user/alice"
	awsPolicy = "aws/111122223333/iam/policy/arn:aws:iam::111122223333:policy/ReadLogs"
	awsAcct   = "aws/111122223333"
	awsEdge   = "aws/111122223333/iam/user-policy/alice/arn:aws:iam::111122223333:policy/ReadLogs"
)

func awsStore() memStore {
	s := safeStore()
	for _, k := range []string{awsUser, awsPolicy, awsAcct, awsEdge} {
		s.evidence[k] = ev(guard.ConfirmedNonTerraform, time.Hour)
	}
	s.parents[awsEdge] = []string{awsUser, awsPolicy, awsAcct}
	return s
}

func review(ack bool, warnings ...iampolicy.WarningCode) *policy.IAMContext {
	a := iampolicy.Analysis{AnalyzerVersion: "t", DocumentHash: "sha256:d", RequiresAck: ack, Digest: "sha256:a",
		Services: []iampolicy.ServiceSummary{{Service: "logs", Actions: []string{"logs:getlogevents"}}}}
	for _, w := range warnings {
		a.Warnings = append(a.Warnings, iampolicy.Warning{Code: w, Statement: 0})
	}
	return &policy.IAMContext{Review: iampolicy.Review{
		Changes:     []iampolicy.Change{{Operation: "ATTACH_USER_POLICY", PrincipalKey: awsUser, TargetKey: awsPolicy}},
		Analyses:    []iampolicy.SourceAnalysis{{SourceKey: awsPolicy, Analysis: a}},
		Residual:    iampolicy.Residual{Kind: iampolicy.ResidualPropagation, MaxSeconds: 60},
		RequiresAck: ack, Digest: "sha256:r",
	}}
}

func awsRequest(iam *policy.IAMContext) policy.Request {
	return policy.Request{Action: policy.ActionRequestCreate, Provider: "aws", ResourceKeys: []string{awsUser, awsPolicy, awsAcct},
		EdgeKey: awsEdge, Entitlement: policy.Entitlement{Kind: "iam_user_policy", Permission: "attach"},
		DurationSeconds: 3600, Reason: "read logs", IAM: iam}
}

// Input schema 3 carries the IAM review to Rego; the bundle allows a clean
// review and denies escalation (non-admin), a full wildcard and a missing review.
func TestIAMRequestPolicy(t *testing.T) {
	a := authorizer(t, bundled(t), awsStore())
	full := review(true, iampolicy.WarnWildcardAction)
	full.Review.Analyses[0].Analysis.Services = []iampolicy.ServiceSummary{{Service: "*", Actions: []string{"*"}, Wildcard: true}}
	for _, tc := range []struct {
		name  string
		actor policy.Actor
		req   policy.Request
		want  error
	}{
		{name: "clean review", actor: requester, req: awsRequest(review(false))},
		{name: "ack-needing review may be requested", actor: requester, req: awsRequest(review(true, iampolicy.WarnBroaderThanRequested))},
		{name: "no review", actor: requester, req: awsRequest(nil), want: policy.ErrIAMReview},
		{name: "privilege escalation by requester", actor: requester, req: awsRequest(review(true, iampolicy.WarnPrivilegeEscalation)), want: policy.ErrPolicyDenied},
		{name: "privilege escalation by admin", actor: policy.Actor{GoogleSub: "sub-requester-1", Roles: []string{"requester", "admin"}, GroupsVerifiedAt: now},
			req: awsRequest(review(true, iampolicy.WarnPrivilegeEscalation))},
		{name: "full wildcard", actor: requester, req: awsRequest(full), want: policy.ErrPolicyDenied},
		{name: "kind/permission not allowed", actor: requester, want: policy.ErrPolicyDenied,
			req: withReq(awsRequest(review(false)), func(r *policy.Request) { r.Entitlement.Permission = "member" })},
		{name: "over aws maximum", actor: requester, want: policy.ErrPolicyDenied,
			req: withReq(awsRequest(review(false)), func(r *policy.Request) { r.DurationSeconds = 43201 })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := a.Authorize(context.Background(), tc.actor, tc.req)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v (decision %+v)", err, tc.want, d.Reasons)
			}
			if tc.req.IAM != nil && (d.Input.IAM == nil || d.Input.IAM.Review.Digest != "sha256:r") {
				t.Fatalf("policy input iam = %+v", d.Input.IAM)
			}
		})
	}
}

// An approval of an aws request needs the review; one that requires
// acknowledgment needs it acknowledged (Go hard check, then Rego).
func TestIAMApprovalNeedsAcknowledgment(t *testing.T) {
	a := authorizer(t, bundled(t), awsStore())
	ap := func(iam *policy.IAMContext) policy.Approval {
		x := approval(policy.ActionApprovalApprove)
		x.Provider, x.ResourceKeys, x.EdgeKey = "aws", []string{awsUser, awsPolicy, awsAcct}, awsEdge
		x.Entitlement = policy.Entitlement{Kind: "iam_user_policy", Permission: "attach"}
		x.ApprovedDurationSeconds, x.RequestedDurationSeconds, x.IAM = 3600, 3600, iam
		return x
	}
	acked := review(true, iampolicy.WarnWildcardResource)
	acked.Acknowledged = true
	for _, tc := range []struct {
		name string
		iam  *policy.IAMContext
		want error
	}{
		{name: "clean review", iam: review(false)},
		{name: "acknowledged", iam: acked},
		{name: "unacknowledged", iam: review(true, iampolicy.WarnWildcardResource), want: policy.ErrIAMReview},
		{name: "no review", want: policy.ErrIAMReview},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := a.AuthorizeApproval(context.Background(), approver, ap(tc.iam))
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v (%v)", err, tc.want, d.Reasons)
			}
		})
	}
	// With an allow-all policy Go still refuses the unacknowledged approval.
	b := authorizer(t, load(t, bundle(allowAll)), awsStore())
	if _, err := b.AuthorizeApproval(context.Background(), approver, ap(review(true))); !errors.Is(err, policy.ErrIAMReview) {
		t.Fatalf("allow-all unacknowledged = %v", err)
	}
}

func TestIAMProvisionNeedsAcknowledgedReview(t *testing.T) {
	a := authorizer(t, bundled(t), awsStore())
	p := func(iam *policy.IAMContext) policy.Provision {
		return policy.Provision{GrantID: "g", RequestID: "r", Provider: "aws", ResourceKeys: []string{awsUser, awsPolicy, awsAcct},
			EdgeKey: awsEdge, Entitlement: policy.Entitlement{Kind: "iam_user_policy", Permission: "attach"},
			ApprovedDurationSeconds: 3600, RequestedDurationSeconds: 3600, Reason: "x", IAM: iam}
	}
	if _, _, err := a.AuthorizeProvision(context.Background(), requester, p(review(false))); err != nil {
		t.Fatalf("clean provision = %v", err)
	}
	if _, _, err := a.AuthorizeProvision(context.Background(), requester, p(review(true))); !errors.Is(err, policy.ErrIAMReview) {
		t.Fatalf("unacknowledged provision = %v", err)
	}
	if _, _, err := a.AuthorizeProvision(context.Background(), requester, p(nil)); !errors.Is(err, policy.ErrIAMReview) {
		t.Fatalf("provision without review = %v", err)
	}
}

func TestAuthorizeConfiguration(t *testing.T) {
	bundled := authorizer(t, bundled(t), safeStore())
	allow := authorizer(t, load(t, bundle(allowAll)), safeStore())
	cfg := policy.Configuration{Action: policy.ActionResourceSelect, Provider: "aws", TargetKey: awsUser, Setting: "MANAGEABLE", Reason: "reviewed"}
	with := func(f func(*policy.Configuration)) policy.Configuration { c := cfg; f(&c); return c }
	for _, tc := range []struct {
		name  string
		a     *policy.Authorizer
		actor policy.Actor
		cfg   policy.Configuration
		want  error
	}{
		{name: "admin selects", a: bundled, actor: admin, cfg: cfg},
		{name: "admin excludes", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) { c.Setting = "EXCLUDED" })},
		{name: "admin registers aws scope", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) {
			c.Action, c.TargetKey, c.Setting = policy.ActionScopeRegister, awsAcct, "approved"
		})},
		{name: "admin maps", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) { c.Action, c.Setting = policy.ActionIdentityMap, "active" })},
		{name: "admin unmaps", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) { c.Action, c.Setting = policy.ActionIdentityUnmap, "revoked" })},
		{name: "admin force revokes", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) {
			c.Action, c.Setting = policy.ActionGrantForceRevoke, "force_revoke"
		})},
		{name: "admin retries revoke", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) {
			c.Action, c.Setting = policy.ActionGrantRetryRevoke, "retry_revoke"
		})},
		{name: "admin ends all", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) {
			c.Action, c.Provider, c.TargetKey, c.Setting = policy.ActionIdentityEndAll, "leasegate", "identity/x", "disabled"
		})},
		{name: "admin re-enables", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) {
			c.Action, c.Provider, c.TargetKey, c.Setting = policy.ActionIdentityEnable, "leasegate", "identity/x", "active"
		})},
		{name: "end all on a provider", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) {
			c.Action, c.Setting = policy.ActionIdentityEndAll, "disabled"
		}), want: policy.ErrPolicyDenied},
		{name: "non-admin force revoke, allow-all policy", a: allow, actor: requester, cfg: with(func(c *policy.Configuration) {
			c.Action, c.Setting = policy.ActionGrantForceRevoke, "force_revoke"
		}), want: guard.ErrAdminRequired},
		{name: "unknown selection", a: bundled, actor: admin, cfg: with(func(c *policy.Configuration) { c.Setting = "PROTECTED" }), want: policy.ErrPolicyDenied},
		{name: "non-admin, allow-all policy", a: allow, actor: requester, cfg: cfg, want: guard.ErrAdminRequired},
		{name: "stale admin, allow-all policy", a: allow, actor: withActor(admin, now.Add(-time.Hour)), cfg: cfg, want: policy.ErrRoleStale},
		{name: "blank reason, allow-all policy", a: allow, actor: admin, cfg: with(func(c *policy.Configuration) { c.Reason = " " }), want: guard.ErrReasonRequired},
		{name: "unknown action", a: allow, actor: admin, cfg: with(func(c *policy.Configuration) { c.Action = "config.everything" }), want: policy.ErrInvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := tc.a.AuthorizeConfiguration(context.Background(), tc.actor, tc.cfg)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v (%v)", err, tc.want, d.Reasons)
			}
			if d.Entrypoint != policy.EntrypointConfiguration {
				t.Fatalf("entrypoint = %s", d.Entrypoint)
			}
		})
	}
}
