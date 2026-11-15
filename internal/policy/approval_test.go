package policy_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

var (
	approver     = policy.Actor{GoogleSub: "sub-approver-1", Roles: []string{"approver"}, Groups: []string{"group:platform-approvers@example.com"}, GroupsVerifiedAt: now}
	selfApprover = policy.Actor{GoogleSub: "sub-requester-1", Roles: []string{"requester", "approver", "self_approver"}, Groups: []string{"group:platform-approvers@example.com"}, GroupsVerifiedAt: now}
)

func approval(action policy.Action) policy.Approval {
	return policy.Approval{
		Action: action, RequestID: "0193f000-0000-7000-8000-000000000001",
		RequesterSub: "sub-requester-1", BeneficiarySub: "sub-requester-1",
		RequiredApprovers: []string{"group:platform-approvers@example.com"},
		Provider:          "github", ResourceKeys: []string{repo}, EdgeKey: edge,
		Entitlement:              policy.Entitlement{Kind: "repository_collaborator", Permission: "read"},
		RequestedDurationSeconds: 21600, ApprovedDurationSeconds: 21600, Reason: "looks fine",
	}
}

func withVerified(a policy.Actor, at time.Time) policy.Actor { a.GroupsVerifiedAt = at; return a }

func withApproval(ap policy.Approval, f func(*policy.Approval)) policy.Approval { f(&ap); return ap }

// T-28 with an allow-all policy: Go still refuses self approval, oversized and
// non-positive durations and a blank rejection reason.
func TestAuthorizeApprovalGoHardChecks(t *testing.T) {
	a := authorizer(t, load(t, bundle(allowAll)), safeStore())
	requesterAsApprover := policy.Actor{GoogleSub: "sub-requester-1", Roles: []string{"requester", "approver"}, Groups: approver.Groups, GroupsVerifiedAt: now}
	for _, tc := range []struct {
		name  string
		actor policy.Actor
		ap    policy.Approval
		want  error
	}{
		{name: "control: approve", actor: approver, ap: approval(policy.ActionApprovalApprove)},
		{name: "control: reject", actor: approver, ap: approval(policy.ActionApprovalReject)},
		{name: "self approval without allowlist", actor: requesterAsApprover, ap: approval(policy.ActionApprovalApprove), want: policy.ErrSelfApproval},
		{
			name: "beneficiary approving", actor: policy.Actor{GoogleSub: "sub-beneficiary", Roles: []string{"approver"}, GroupsVerifiedAt: now}, want: policy.ErrSelfApproval,
			ap: withApproval(approval(policy.ActionApprovalApprove), func(ap *policy.Approval) { ap.BeneficiarySub = "sub-beneficiary" }),
		},
		{name: "self approval with self_approver", actor: selfApprover, ap: approval(policy.ActionApprovalApprove)},
		{
			name: "approved above policy maximum", actor: approver, want: policy.ErrDurationExceedsPolicy,
			ap: withApproval(approval(policy.ActionApprovalApprove), func(ap *policy.Approval) { ap.ApprovedDurationSeconds = 86401 }),
		},
		{
			name: "approved zero", actor: approver, want: policy.ErrInvalidRequest,
			ap: withApproval(approval(policy.ActionApprovalApprove), func(ap *policy.Approval) { ap.ApprovedDurationSeconds = 0 }),
		},
		{
			name: "approved negative", actor: approver, want: policy.ErrInvalidRequest,
			ap: withApproval(approval(policy.ActionApprovalApprove), func(ap *policy.Approval) { ap.ApprovedDurationSeconds = -18446744073 }),
		},
		{
			name: "reject with blank reason", actor: approver, want: guard.ErrReasonRequired,
			ap: withApproval(approval(policy.ActionApprovalReject), func(ap *policy.Approval) { ap.Reason = " \t" }),
		},
		{name: "unknown action", actor: approver, ap: approval("approval.everything"), want: policy.ErrInvalidRequest},
		{
			name: "approved longer than requested", actor: approver, want: policy.ErrDurationExceedsPolicy,
			ap: withApproval(approval(policy.ActionApprovalApprove), func(ap *policy.Approval) { ap.ApprovedDurationSeconds = 21601 }),
		},
		{
			name: "approve with stale groups", actor: withVerified(approver, now.Add(-6*time.Minute)), want: policy.ErrRoleStale,
			ap: approval(policy.ActionApprovalApprove),
		},
		{
			name: "reject with stale groups", actor: withVerified(approver, now.Add(-6*time.Minute)), want: policy.ErrRoleStale,
			ap: approval(policy.ActionApprovalReject),
		},
		{name: "approve with unverified groups", actor: withVerified(approver, time.Time{}), ap: approval(policy.ActionApprovalApprove), want: policy.ErrRoleStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := a.AuthorizeApproval(context.Background(), tc.actor, tc.ap)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v (decision %+v)", err, tc.want, d)
			}
		})
	}
}

// T-28 with the real bundle: OPA itself requires approver authority.
func TestAuthorizeApprovalRealPolicy(t *testing.T) {
	a := authorizer(t, load(t, policies.Bundle), safeStore())
	ctx := context.Background()

	d, err := a.AuthorizeApproval(ctx, approver, approval(policy.ActionApprovalApprove))
	if err != nil || !d.Allow || d.MaxDurationSeconds != 21600 || d.Entrypoint != policy.EntrypointApproval {
		t.Fatalf("authorized approver: %+v, %v", d, err)
	}
	// The approver may shorten, never lengthen, the requested duration.
	if _, err := a.AuthorizeApproval(ctx, approver, withApproval(approval(policy.ActionApprovalApprove), func(ap *policy.Approval) { ap.ApprovedDurationSeconds = 3600 })); err != nil {
		t.Fatalf("shortened approval: %v", err)
	}
	if _, err := a.AuthorizeApproval(ctx, approver, withApproval(approval(policy.ActionApprovalApprove), func(ap *policy.Approval) { ap.ApprovedDurationSeconds = 21601 })); !errors.Is(err, policy.ErrPolicyDenied) {
		t.Fatalf("lengthened approval: %v", err)
	}
	for name, actor := range map[string]policy.Actor{
		"not in required group": {GoogleSub: "sub-approver-2", Roles: []string{"approver"}, Groups: []string{"group:other"}, GroupsVerifiedAt: now},
		"group without role":    {GoogleSub: "sub-approver-3", Roles: []string{"requester"}, Groups: approver.Groups, GroupsVerifiedAt: now},
		"admin is not approver": {GoogleSub: "sub-admin-1", Roles: []string{"admin"}, GroupsVerifiedAt: now},
		"auditor":               {GoogleSub: "sub-auditor-1", Roles: []string{"auditor"}, Groups: approver.Groups, GroupsVerifiedAt: now},
	} {
		if _, err := a.AuthorizeApproval(ctx, actor, approval(policy.ActionApprovalApprove)); !errors.Is(err, policy.ErrPolicyDenied) {
			t.Errorf("%s: err = %v, want ErrPolicyDenied", name, err)
		}
	}
	// Self approval is denied by OPA as well as Go; allowed only with self_approver.
	selfNoAllow := policy.Actor{GoogleSub: "sub-requester-1", Roles: []string{"requester", "approver"}, Groups: approver.Groups, GroupsVerifiedAt: now}
	if _, err := a.AuthorizeApproval(ctx, selfNoAllow, approval(policy.ActionApprovalApprove)); !errors.Is(err, policy.ErrPolicyDenied) || !errors.Is(err, policy.ErrSelfApproval) {
		t.Fatalf("self approval not denied by both layers: %v", err)
	}
	if _, err := a.AuthorizeApproval(ctx, selfApprover, approval(policy.ActionApprovalApprove)); err != nil {
		t.Fatalf("allowlisted self approval: %v", err)
	}
	// A named user approver.
	named := withApproval(approval(policy.ActionApprovalApprove), func(ap *policy.Approval) { ap.RequiredApprovers = []string{"user:sub-approver-9"} })
	if _, err := a.AuthorizeApproval(ctx, policy.Actor{GoogleSub: "sub-approver-9", Roles: []string{"approver"}, GroupsVerifiedAt: now}, named); err != nil {
		t.Fatalf("named user approver: %v", err)
	}
	if _, err := a.AuthorizeApproval(ctx, approver, withApproval(approval(policy.ActionApprovalReject), func(ap *policy.Approval) { ap.Reason = "" })); !errors.Is(err, policy.ErrPolicyDenied) || !errors.Is(err, guard.ErrReasonRequired) {
		t.Fatalf("reject without reason not denied by both layers: %v", err)
	}
	if _, err := a.AuthorizeApproval(ctx, approver, approval(policy.ActionApprovalReject)); err != nil {
		t.Fatalf("reject: %v", err)
	}
}

func provision() policy.Provision {
	return policy.Provision{
		GrantID: "0193f000-0000-7000-8000-000000000002", RequestID: "0193f000-0000-7000-8000-000000000001",
		Beneficiary: policy.Principal{GoogleSub: "sub-requester-1"}, RequiredApprovers: []string{"group:platform-approvers@example.com"},
		Provider: "github", ResourceKeys: []string{repo}, EdgeKey: edge,
		Entitlement:             policy.Entitlement{Kind: "repository_collaborator", Permission: "read"},
		ApprovedDurationSeconds: 21600, RequestedDurationSeconds: 21600, Reason: "debug ci",
	}
}

// The worker preflight decision re-runs the guard and the current policy.
func TestAuthorizeProvision(t *testing.T) {
	ctx := context.Background()
	embedded := load(t, policies.Bundle)

	d, snap, err := authorizer(t, embedded, safeStore()).AuthorizeProvision(ctx, requester, provision())
	if err != nil || !d.Allow || d.Entrypoint != policy.EntrypointProvision || snap.Terraform != guard.ConfirmedNonTerraform || snap.Edge != guard.EdgeAbsent {
		t.Fatalf("safe provision: %+v %+v %v", d, snap, err)
	}
	// Old request-time role snapshot: provisioning does not need a fresh group check.
	if _, _, err := authorizer(t, embedded, safeStore()).AuthorizeProvision(ctx, withActor(requester, now.Add(-48*time.Hour)), provision()); err != nil {
		t.Fatalf("provision with old snapshot: %v", err)
	}

	allow := load(t, bundle(allowAll))
	for _, tc := range []struct {
		name   string
		mutate func(memStore)
		p      policy.Provision
		want   error
	}{
		{name: "T-01 protected target", p: provision(), want: guard.ErrProtectedTerraform, mutate: func(s memStore) { s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour) }},
		{name: "T-02 stale", p: provision(), want: guard.ErrEvidenceStale, mutate: func(s memStore) { s.evidence[repo] = ev(guard.ConfirmedNonTerraform, 25*time.Hour) }},
		{name: "T-04 edge exists", p: provision(), want: guard.ErrEdgeExists, mutate: func(s memStore) { s.edges[edge] = guard.Edge{} }},
		{name: "emergency over cap", p: func() policy.Provision {
			p := provision()
			p.Emergency, p.ApprovedDurationSeconds = true, 7200
			return p
		}(), want: guard.ErrEmergencyCap},
		{name: "non-positive duration", p: func() policy.Provision { p := provision(); p.ApprovedDurationSeconds = 0; return p }(), want: policy.ErrInvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := safeStore()
			if tc.mutate != nil {
				tc.mutate(s)
			}
			who := requester
			if tc.p.Emergency {
				who = admin
			}
			_, _, err := authorizer(t, allow, s).AuthorizeProvision(ctx, who, tc.p)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	// Real policy denies too (defence in depth), and a nil engine fails closed.
	s := safeStore()
	s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour)
	if _, _, err := authorizer(t, embedded, s).AuthorizeProvision(ctx, requester, provision()); !errors.Is(err, policy.ErrPolicyDenied) || !errors.Is(err, guard.ErrProtectedTerraform) {
		t.Fatalf("protected provision not denied by both layers: %v", err)
	}
	if _, _, err := authorizer(t, nil, safeStore()).AuthorizeProvision(ctx, requester, provision()); !errors.Is(err, policy.ErrPolicyError) {
		t.Fatalf("nil engine provision: %v", err)
	}
	var nilA *policy.Authorizer
	if _, _, err := nilA.AuthorizeProvision(ctx, requester, provision()); !errors.Is(err, policy.ErrPolicyError) {
		t.Fatalf("nil authorizer provision: %v", err)
	}
}

// ID-004: only an admin with a fresh role check may request for someone else.
func TestAuthorizeOnBehalf(t *testing.T) {
	ctx := context.Background()
	for _, e := range []*policy.Engine{load(t, bundle(allowAll)), load(t, policies.Bundle)} {
		a := authorizer(t, e, safeStore())
		other := withReq(githubRead(), func(r *policy.Request) { r.Beneficiary = policy.Principal{GoogleSub: "sub-someone-else"} })
		if _, err := a.Authorize(ctx, requester, other); !errors.Is(err, policy.ErrOnBehalfRequiresAdmin) {
			t.Fatalf("requester on behalf: %v", err)
		}
		adminRequester := policy.Actor{GoogleSub: "sub-admin-1", Roles: []string{"requester", "admin"}, GroupsVerifiedAt: now}
		if _, err := a.Authorize(ctx, adminRequester, other); err != nil {
			t.Fatalf("admin on behalf: %v", err)
		}
		if _, err := a.Authorize(ctx, withActor(adminRequester, now.Add(-time.Hour)), other); !errors.Is(err, policy.ErrRoleStale) {
			t.Fatalf("stale admin on behalf: %v", err)
		}
	}
	// The beneficiary reaches policy input separately from the actor.
	echo := load(t, bundle(`decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 86400, "constraints": {},
	"reasons": [input.beneficiary.google_sub, input.request.requester_sub, input.request.beneficiary_sub, concat(",", input.actor.groups)]}`))
	adminRequester := policy.Actor{GoogleSub: "sub-admin-1", Roles: []string{"requester", "admin"}, Groups: []string{"group:ops"}, GroupsVerifiedAt: now}
	d, err := authorizer(t, echo, safeStore()).Authorize(ctx, adminRequester, withReq(githubRead(), func(r *policy.Request) { r.Beneficiary = policy.Principal{GoogleSub: "sub-b"} }))
	if err != nil || strings.Join(d.Reasons, "|") != "sub-b|sub-admin-1|sub-b|group:ops" {
		t.Fatalf("policy saw %v (%v)", d.Reasons, err)
	}
}

// Decision.Record carries the policy outcome and the Go guard outcome (spec 7.4).
func TestDecisionRecord(t *testing.T) {
	ctx := context.Background()
	actorID := uuid.New()
	embedded := load(t, policies.Bundle)

	d, err := authorizer(t, embedded, safeStore()).Authorize(ctx, requester, githubRead())
	r := d.Record(&actorID, err)
	if r.ID.String() != d.ID || r.Code != "ALLOW" || !r.Allow || r.GuardResult != "PASS" || r.GuardError != "" ||
		r.Entrypoint != string(policy.EntrypointRequest) || r.Action != "request.create" || r.BundleSHA256 != embedded.Digest() ||
		!strings.HasPrefix(r.InputDigest, "sha256:") || len(r.InputDigest) != 71 || r.ActorID != &actorID || r.InputEvidence == nil {
		t.Fatalf("allow record = %+v", r)
	}

	s := safeStore()
	s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour)
	d, err = authorizer(t, load(t, bundle(allowAll)), s).Authorize(ctx, requester, githubRead())
	r = d.Record(nil, err)
	if r.Code != "ALLOW" || r.GuardResult != "DENY" || !strings.Contains(r.GuardError, "Terraform") {
		t.Fatalf("guard deny record = %+v", r)
	}

	d, err = authorizer(t, nil, safeStore()).Authorize(ctx, requester, githubRead())
	r = d.Record(nil, err)
	if r.Code != "DENY_POLICY_ERROR" || r.Allow || r.EvalError == "" || r.GuardResult != "PASS" {
		t.Fatalf("policy error record = %+v", r)
	}

	d, err = authorizer(t, embedded, safeStore()).AuthorizeApproval(ctx, approver, approval(policy.ActionApprovalApprove))
	if r = d.Record(nil, err); r.GuardResult != "SKIPPED" || r.Action != "approval.approve" || r.Code != "ALLOW" {
		t.Fatalf("approval record = %+v", r)
	}

	// Early validation failures (no evaluation) still yield a recordable deny.
	d, err = authorizer(t, embedded, safeStore()).Authorize(ctx, requester, withReq(githubRead(), func(r *policy.Request) { r.DurationSeconds = 0 }))
	r = d.Record(nil, err)
	if r.ID == uuid.Nil || r.Code != "DENY" || r.Allow || r.Entrypoint == "" || r.Action == "" || r.GuardResult != "SKIPPED" || r.GuardError == "" {
		t.Fatalf("early deny record = %+v", r)
	}
	var nilA *policy.Authorizer
	d, err = nilA.Authorize(ctx, requester, githubRead())
	if r = d.Record(nil, err); r.ID == uuid.Nil || r.Entrypoint == "" || r.Action == "" || r.Allow {
		t.Fatalf("nil authorizer record = %+v", r)
	}
}

// Codex P1 #3 (T-05): the production provision decision authorizes sharing
// an exact verified broker-owned assignment (guard and embedded policy both
// see BROKER_OWNED_VERIFIED); the hard guard denies a share onto any other
// edge, a plain grant onto a shareable edge, and a share on a protected target.
func TestAuthorizeProvisionShare(t *testing.T) {
	ctx := context.Background()
	embedded := load(t, policies.Bundle)
	share := provision()
	share.Share = true
	shareable := guard.Edge{BrokerCreated: true, Removable: true, Shareable: true}

	s := safeStore()
	s.edges[edge] = shareable
	d, snap, err := authorizer(t, embedded, s).AuthorizeProvision(ctx, requester, share)
	if err != nil || !d.Allow || snap.Edge != guard.EdgeBrokerOwnedVerified || d.Input.Ownership.ProviderEdge != guard.EdgeBrokerOwnedVerified {
		t.Fatalf("share: %+v %+v %v", d, snap, err)
	}
	for _, tc := range []struct {
		name   string
		edge   *guard.Edge
		share  bool
		mutate func(memStore)
		want   error
	}{
		{name: "plain grant onto shareable edge", edge: &shareable, want: guard.ErrEdgeExists},
		{name: "share of observed edge", edge: &guard.Edge{}, share: true, want: guard.ErrEdgeExists},
		{name: "share of unverified broker edge", edge: &guard.Edge{BrokerCreated: true, Removable: true}, share: true, want: guard.ErrEdgeExists},
		{name: "share of absent edge", share: true, want: guard.ErrEdgeExists},
		{name: "share on protected target", edge: &shareable, share: true, want: guard.ErrProtectedTerraform,
			mutate: func(s memStore) { s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := safeStore()
			if tc.edge != nil {
				s.edges[edge] = *tc.edge
			}
			if tc.mutate != nil {
				tc.mutate(s)
			}
			p := provision()
			p.Share = tc.share
			if _, _, err := authorizer(t, embedded, s).AuthorizeProvision(ctx, requester, p); !errors.Is(err, tc.want) {
				t.Fatalf("err=%v, want %v", err, tc.want)
			}
		})
	}
}
