package awsiam_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"
	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/awsiam/iamfake"
)

var _ awsiam.API = (*iamfake.Fake)(nil)

const (
	readS3   = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/report.csv"}]}`
	readAll  = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:Get*","ec2:Describe*"],"Resource":"*"}]}`
	logsOnly = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:GetLogEvents","Resource":"*"}]}`
	custom   = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::data"}]}`
)

func trustDoc(principal string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"}]}`
}

type fixture struct {
	f     *iamfake.Fake
	p     *awsiam.Provider
	alice *iamfake.User
	pol   *iamfake.Policy // customer managed ReadS3
	ro    *iamfake.Policy // AWS managed ReadOnlyAccess
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := iamfake.New(acct)
	x := &fixture{f: f, p: awsiam.New(acct, f)}
	x.alice = f.AddUser("alice", map[string]string{"team": "data"})
	f.AddUser("bob", nil)
	x.pol = f.AddPolicy("ReadS3", readS3, false)
	x.ro = f.AddPolicy("ReadOnlyAccess", readAll, true)
	g := f.AddGroup("Devs")
	f.AddRole("Admin", "/ops/", trustDoc(`{"AWS":"arn:aws:iam::`+acct+`:root"}`), 3600)
	f.AddRole("Svc", "/", trustDoc(`{"Service":"ec2.amazonaws.com"}`), 0)
	f.Mutate(func(s *iamfake.State) {
		s.Users["bob"].Attached = []string{x.ro.ARN}
		g.Attached = []string{x.ro.ARN}
		g.Inline["logs"] = logsOnly
		g.Members = []string{"bob"}
	})
	return x
}

func (x *fixture) target(edge string) providers.Target {
	e, err := awsiam.ParseEdgeKey(edge)
	if err != nil {
		panic(err)
	}
	return providers.Target{Provider: domain.ProviderAWS, EdgeKey: edge, ResourceKeys: e.ParentKeys(), PrincipalID: x.alice.ID}
}

func (x *fixture) op(kind providers.OpKind, edge string, ent domain.Entitlement) providers.Operation {
	t := x.target(edge)
	return providers.Operation{ID: uuid.New(), Kind: kind, Target: t, Entitlement: ent, PrincipalID: t.PrincipalID}
}

func userPolicyEdge(arn string) string { return "aws/" + acct + "/iam/user-policy/alice/" + arn }

const groupEdge = "aws/" + acct + "/iam/group-member/Devs/alice"

func customEdge(t *testing.T, doc string) string {
	d, err := iampolicy.Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	return "aws/" + acct + "/iam/user-custom-policy/alice/" + strings.TrimPrefix(d.Hash, "sha256:")
}

func assumeEdge(role string) string { return "aws/" + acct + "/iam/user-assume/alice/" + role }

var (
	entPolicy = domain.Entitlement{Kind: awsiam.KindUserPolicy, Permission: awsiam.PermAttach}
	entGroup  = domain.Entitlement{Kind: awsiam.KindGroupMember, Permission: awsiam.PermMember}
	entCustom = domain.Entitlement{Kind: awsiam.KindCustomPolicy, Permission: awsiam.PermAttach, IAM: &domain.IAMEntitlement{PolicyDocument: custom}}
	entAssume = domain.Entitlement{Kind: awsiam.KindRoleAssume, Permission: awsiam.PermAssume}
)

func permanent(err error) bool { return errors.Is(err, providers.ErrPermanent) }

// lifecycle runs Inspect, Plan, Preflight, Apply, VerifyApply, Revoke and
// VerifyRevoke for one grant and checks readback at every step.
func lifecycle(t *testing.T, x *fixture, op providers.Operation) providers.Verification {
	t.Helper()
	ctx := context.Background()
	obs, err := x.p.Inspect(ctx, op.Target)
	if err != nil || obs.Present {
		t.Fatalf("before: %+v %v, want absent", obs, err)
	}
	plan, err := x.p.Plan(ctx, providers.ApprovedRequest{Target: op.Target, Entitlement: op.Entitlement}, obs)
	if err != nil || len(plan.Operations) != 1 || len(plan.Rollback) != 1 || plan.Rollback[0].Kind != providers.OpRevoke {
		t.Fatalf("plan %+v %v", plan, err)
	}
	ev, err := x.p.Preflight(ctx, plan)
	if err != nil || ev.Observed.Present || !strings.HasPrefix(ev.Digest, "sha256:") {
		t.Fatalf("preflight %+v %v", ev, err)
	}
	writes := x.f.Writes()
	res, err := x.p.Apply(ctx, op)
	if err != nil || res.Outcome != providers.OutcomeApplied {
		t.Fatalf("apply %+v %v", res, err)
	}
	if x.f.Writes() == writes {
		t.Fatal("apply wrote nothing")
	}
	v, err := x.p.VerifyApply(ctx, op)
	if err != nil || !v.Present || !v.MatchesExpected || v.Observed.Hash == "" {
		t.Fatalf("verify apply %+v %v", v, err)
	}
	again, err := x.p.Inspect(ctx, op.Target)
	if err != nil || !again.Present || again.Hash != v.Observed.Hash {
		t.Fatalf("inspect after apply %+v %v: hash must equal the verified post-state", again, err)
	}
	// A retried APPLY on the present edge never writes again (SEC-003).
	writes = x.f.Writes()
	if res, err := x.p.Apply(ctx, op); err != nil || res.Outcome != providers.OutcomeNoopAlreadyPresent || x.f.Writes() != writes {
		t.Fatalf("second apply %+v %v (writes %d -> %d)", res, err, writes, x.f.Writes())
	}
	rev := op
	rev.ID, rev.Kind = uuid.New(), providers.OpRevoke
	if res, err := x.p.Revoke(ctx, rev); err != nil || res.Outcome != providers.OutcomeApplied {
		t.Fatalf("revoke %+v %v", res, err)
	}
	if vr, err := x.p.VerifyRevoke(ctx, rev); err != nil || vr.Present {
		t.Fatalf("verify revoke %+v %v", vr, err)
	}
	if res, err := x.p.Revoke(ctx, rev); err != nil || res.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatalf("idempotent revoke %+v %v", res, err)
	}
	return v
}

func TestUserPolicyLifecycle(t *testing.T) {
	x := newFixture(t)
	for _, arn := range []string{x.pol.ARN, x.ro.ARN} {
		v := lifecycle(t, x, x.op(providers.OpApply, userPolicyEdge(arn), entPolicy))
		if v.Observed.CreatedByOperation != uuid.Nil {
			t.Fatal("an attachment carries no creation evidence")
		}
	}
	if n := x.f.Calls("AttachUserPolicy"); n != 2 {
		t.Fatalf("AttachUserPolicy %d, want 2", n)
	}
}

func TestGroupMemberLifecycle(t *testing.T) {
	x := newFixture(t)
	lifecycle(t, x, x.op(providers.OpApply, groupEdge, entGroup))
	if n := x.f.Calls("AddUserToGroup"); n != 1 {
		t.Fatalf("AddUserToGroup %d, want 1", n)
	}
}

// T-04: a preexisting attachment or membership is observed, never written,
// and Apply reports it NOOP_ALREADY_PRESENT.
func TestPreexistingEdgeNeverWritten(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	x.f.Mutate(func(s *iamfake.State) {
		s.Users["alice"].Attached = []string{x.pol.ARN}
		s.Groups["Devs"].Members = append(s.Groups["Devs"].Members, "alice")
	})
	for _, c := range []struct {
		edge string
		ent  domain.Entitlement
	}{{userPolicyEdge(x.pol.ARN), entPolicy}, {groupEdge, entGroup}} {
		op := x.op(providers.OpApply, c.edge, c.ent)
		obs, err := x.p.Inspect(ctx, op.Target)
		if err != nil || !obs.Present || obs.CreatedByOperation != uuid.Nil {
			t.Fatalf("%s: %+v %v, want present without creation evidence", c.edge, obs, err)
		}
		if res, err := x.p.Apply(ctx, op); err != nil || res.Outcome != providers.OutcomeNoopAlreadyPresent {
			t.Fatalf("%s: apply %+v %v", c.edge, res, err)
		}
	}
	if x.f.Writes() != 0 {
		t.Fatalf("%d writes onto preexisting edges", x.f.Writes())
	}
}

func TestCustomPolicyLifecycle(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	edge := customEdge(t, custom)
	op := x.op(providers.OpApply, edge, entCustom)

	// Crash window: the policy was created, the attach failed transiently.
	x.f.Fail("AttachUserPolicy", errors.New("connection reset"))
	if _, err := x.p.Apply(ctx, op); err == nil || permanent(err) {
		t.Fatalf("apply err %v, want transient", err)
	}
	var arn string
	x.f.Mutate(func(s *iamfake.State) {
		for k, p := range s.Policies {
			if p.Path == awsiam.PolicyPath {
				arn = k
			}
		}
	})
	p := x.f.Policy(arn)
	if p == nil || !strings.HasPrefix(p.Name, awsiam.PolicyNamePrefix) || p.Tags[awsiam.TagOwner] != awsiam.TagOwnerValue ||
		p.Tags[awsiam.TagOperation] != op.ID.String() {
		t.Fatalf("broker policy %+v", p)
	}
	if obs, err := x.p.Inspect(ctx, op.Target); err != nil || obs.Present {
		t.Fatalf("unattached broker policy is not access: %+v %v", obs, err)
	}
	// The retry of the same operation reuses its own policy.
	if res, err := x.p.Apply(ctx, op); err != nil || res.Outcome != providers.OutcomeApplied || x.f.Calls("CreatePolicy") != 1 {
		t.Fatalf("retry %+v %v (CreatePolicy %d)", res, err, x.f.Calls("CreatePolicy"))
	}
	v, err := x.p.VerifyApply(ctx, op)
	// The policy's operation tag proves the policy, never the attachment:
	// IAM attachments carry no creation evidence of their own.
	if err != nil || !v.Present || !v.MatchesExpected || v.Observed.CreatedByOperation != uuid.Nil {
		t.Fatalf("verify %+v %v, want no attachment creation evidence", v, err)
	}

	// Out-of-band drift of the broker policy content is visible in the hash.
	x.f.AddPolicyVersion(arn, readAll)
	if d, _ := x.p.Inspect(ctx, op.Target); d.Hash == v.Observed.Hash {
		t.Fatal("a new default version must change the observed hash")
	}
	if vv, _ := x.p.VerifyApply(ctx, op); vv.MatchesExpected {
		t.Fatal("drifted broker policy still matches")
	}

	rev := op
	rev.ID, rev.Kind = uuid.New(), providers.OpRevoke
	if _, err := x.p.Revoke(ctx, rev); err != nil {
		t.Fatal(err)
	}
	if vr, err := x.p.VerifyRevoke(ctx, rev); err != nil || vr.Present {
		t.Fatalf("verify revoke %+v %v", vr, err)
	}
	if x.f.Policy(arn) != nil || x.f.Calls("DeletePolicyVersion") != 1 {
		t.Fatalf("broker policy not cleaned up (versions deleted %d)", x.f.Calls("DeletePolicyVersion"))
	}

	// Another operation never adopts a policy it did not create.
	lifecycle(t, x, x.op(providers.OpApply, edge, entCustom))
	other := x.op(providers.OpApply, edge, entCustom)
	if _, err := x.p.Apply(ctx, other); err != nil {
		t.Fatal(err)
	}
	x.f.Mutate(func(s *iamfake.State) {
		s.Users["alice"].Attached = nil
	})
	if _, err := x.p.Apply(ctx, x.op(providers.OpApply, edge, entCustom)); !permanent(err) {
		t.Fatalf("apply over another operation's policy: %v, want permanent", err)
	}

	// The document must be the one the edge key names.
	bad := entCustom
	bad.IAM = &domain.IAMEntitlement{PolicyDocument: readS3}
	if _, err := x.p.Plan(ctx, providers.ApprovedRequest{Target: x.target(edge), Entitlement: bad}, providers.ObservedState{}); !permanent(err) {
		t.Fatalf("plan with a different document: %v, want permanent", err)
	}
}

// A permanent attach failure removes the policy this call just created.
func TestCustomPolicyAttachFailureCleansUp(t *testing.T) {
	x := newFixture(t)
	x.f.Fail("AttachUserPolicy", &types.LimitExceededException{Message: aws.String("10 policies")})
	if _, err := x.p.Apply(context.Background(), x.op(providers.OpApply, customEdge(t, custom), entCustom)); !permanent(err) {
		t.Fatalf("err %v, want permanent", err)
	}
	if x.f.Calls("DeletePolicy") != 1 {
		t.Fatal("orphan broker policy left behind")
	}
}

func TestRoleAssume(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	op := x.op(providers.OpApply, assumeEdge("Admin"), entAssume)
	lifecycle(t, x, op)
	if _, err := x.p.Apply(ctx, op); err != nil {
		t.Fatal(err)
	}
	var doc string
	x.f.Mutate(func(s *iamfake.State) {
		for _, p := range s.Policies {
			if p.Path == awsiam.PolicyPath {
				doc = p.Versions[0]
			}
		}
	})
	if !strings.Contains(doc, `"arn:aws:iam::`+acct+`:role/ops/Admin"`) || !strings.Contains(doc, `"sts:AssumeRole"`) {
		t.Fatalf("assume policy %s must allow exactly the role ARN", doc)
	}

	// T-06: trust that does not delegate to the account never yields a grant.
	for name, role := range map[string]string{"service-only": "Svc", "rejects": "Bob"} {
		if role == "Bob" {
			x.f.AddRole(role, "/", trustDoc(`{"AWS":"arn:aws:iam::`+acct+`:user/bob"}`), 0)
		}
		t2 := x.target(assumeEdge(role))
		if _, err := x.p.Plan(ctx, providers.ApprovedRequest{Target: t2, Entitlement: entAssume}, providers.ObservedState{}); !permanent(err) {
			t.Fatalf("%s: plan err %v, want permanent", name, err)
		}
	}
	// Trust that names the user directly is access we observe, never own.
	x.f.AddRole("Direct", "/", trustDoc(`{"AWS":"arn:aws:iam::`+acct+`:user/alice"}`), 0)
	if obs, err := x.p.Inspect(ctx, x.target(assumeEdge("Direct"))); err != nil || !obs.Present || obs.CreatedByOperation != uuid.Nil {
		t.Fatalf("trust naming the user: %+v %v, want present (ALREADY_HAS_ACCESS)", obs, err)
	}
}

// ID-003: a recreated same-name user is a different principal. Writes fail
// permanently, readback shows our edge absent, and revoke never touches it.
func TestRecreatedUserIsNotThePrincipal(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	op := x.op(providers.OpApply, userPolicyEdge(x.pol.ARN), entPolicy)
	x.f.DeleteUser("alice")
	x.f.AddUser("alice", nil)
	x.f.Mutate(func(s *iamfake.State) {
		s.Users["alice"].Attached = []string{x.pol.ARN}
	})
	if _, err := x.p.Plan(ctx, providers.ApprovedRequest{Target: op.Target, Entitlement: op.Entitlement}, providers.ObservedState{}); !permanent(err) {
		t.Fatalf("plan: %v, want permanent", err)
	}
	if _, err := x.p.Apply(ctx, op); !permanent(err) {
		t.Fatalf("apply: %v, want permanent", err)
	}
	if obs, err := x.p.Inspect(ctx, op.Target); err != nil || obs.Present {
		t.Fatalf("inspect %+v %v, want absent for our principal", obs, err)
	}
	rev := op
	rev.Kind = providers.OpRevoke
	if res, err := x.p.Revoke(ctx, rev); err != nil || res.Outcome != providers.OutcomeNoopAlreadyPresent || x.f.Writes() != 0 {
		t.Fatalf("revoke %+v %v, writes %d", res, err, x.f.Writes())
	}
}

func TestInvalidTargets(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	for name, c := range map[string]struct {
		edge string
		ent  domain.Entitlement
	}{
		"group policy is never requestable": {"aws/" + acct + "/iam/group-policy/Devs/" + x.pol.ARN, entPolicy},
		"kind mismatch":                     {groupEdge, entPolicy},
		"other account":                     {"aws/444455556666/iam/group-member/Devs/alice", entGroup},
		"not a key":                         {"mock/acct-1/repo/x", entGroup},
	} {
		op := x.op(providers.OpApply, groupEdge, c.ent)
		op.Target.EdgeKey = c.edge
		if _, err := x.p.Apply(ctx, op); !permanent(err) {
			t.Errorf("%s: apply %v, want permanent", name, err)
		}
		if _, err := x.p.Plan(ctx, providers.ApprovedRequest{Target: op.Target, Entitlement: c.ent}, providers.ObservedState{}); !permanent(err) {
			t.Errorf("%s: plan %v, want permanent", name, err)
		}
	}
	if _, err := x.p.CancelInvitation(ctx, providers.Operation{}, "x"); !permanent(err) {
		t.Fatalf("cancel invitation %v, want permanent", err)
	}
	if x.f.Writes() != 0 {
		t.Fatal("invalid target written")
	}
}

func TestErrorClassification(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	op := x.op(providers.OpApply, userPolicyEdge(x.pol.ARN), entPolicy)
	for name, c := range map[string]struct {
		err  error
		perm bool
	}{
		"throttled":     {&smithy.GenericAPIError{Code: "Throttling", Fault: smithy.FaultClient}, false},
		"server":        {&types.ServiceFailureException{Message: aws.String("x")}, false},
		"network":       {errors.New("dial tcp: i/o timeout"), false},
		"access denied": {&smithy.GenericAPIError{Code: "AccessDenied", Fault: smithy.FaultClient}, true},
		"quota":         {&types.LimitExceededException{Message: aws.String("x")}, true},
	} {
		x.f.Fail("AttachUserPolicy", c.err)
		_, err := x.p.Apply(ctx, op)
		if err == nil || permanent(err) != c.perm {
			t.Errorf("%s: %v, want permanent=%t", name, err, c.perm)
		}
	}
}

// T-26: IAM is eventually consistent; readback is what decides.
func TestReadbackLag(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	op := x.op(providers.OpApply, userPolicyEdge(x.pol.ARN), entPolicy)
	if _, err := x.p.Apply(ctx, op); err != nil {
		t.Fatal(err)
	}
	x.f.Lag(1)
	if v, _ := x.p.VerifyApply(ctx, op); v.Present {
		t.Fatal("lagging readback reported present")
	}
	if v, _ := x.p.VerifyApply(ctx, op); !v.MatchesExpected {
		t.Fatal("readback after the lag not present")
	}
	rev := op
	rev.Kind = providers.OpRevoke
	if _, err := x.p.Revoke(ctx, rev); err != nil {
		t.Fatal(err)
	}
	x.f.Lag(1)
	if v, _ := x.p.VerifyRevoke(ctx, rev); !v.Present {
		t.Fatal("lagging readback after revoke reported absent")
	}
	if v, _ := x.p.VerifyRevoke(ctx, rev); v.Present {
		t.Fatal("still present after the lag")
	}
}

func byKey(rs []providers.Resource) map[string]providers.Resource {
	m := map[string]providers.Resource{}
	for _, r := range rs {
		m[r.Key] = r
	}
	return m
}

func TestDiscover(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	x.alice.Boundary = "arn:aws:iam::" + acct + ":policy/Boundary"
	x.f.Mutate(func(s *iamfake.State) {
		s.Users["alice"].Inline["mine"] = logsOnly
		s.Roles["Admin"].Attached = []string{x.pol.ARN}
		s.Roles["Admin"].Tags = map[string]string{"managed-by": "terraform"}
	})
	// Broker-owned policy left by an earlier grant.
	op := x.op(providers.OpApply, customEdge(t, custom), entCustom)
	if _, err := x.p.Apply(ctx, op); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.p.Discover(ctx, providers.Scope{Provider: domain.ProviderAWS, ScopeKey: "444455556666"}, ""); !permanent(err) {
		t.Fatalf("other account: %v, want permanent", err)
	}
	rs, err := providers.DiscoverAll(ctx, x.p, providers.Scope{Provider: domain.ProviderAWS, ScopeKey: acct})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(rs)
	u := m[awsiam.UserKey(acct, "alice")]
	if u.Kind != "resource" || u.ProviderIDs[awsiam.IDUniqueID] != x.alice.ID || u.ProviderIDs[awsiam.IDARN] != "arn:aws:iam::"+acct+":user/alice" ||
		u.Tags["team"] != "data" || u.Metadata[awsiam.MetaPermissionsBoundary] != x.alice.Boundary || u.Metadata[awsiam.MetaPath] != "/" {
		t.Fatalf("user %+v", u)
	}
	var inline map[string]string
	if err := json.Unmarshal([]byte(u.Metadata[awsiam.MetaInlinePolicies]), &inline); err != nil || inline["mine"] != logsOnly {
		t.Fatalf("inline policies %q %v", u.Metadata[awsiam.MetaInlinePolicies], err)
	}
	if r := m[awsiam.RoleKey(acct, "Admin")]; r.Metadata[awsiam.MetaTrustPolicy] != trustDoc(`{"AWS":"arn:aws:iam::`+acct+`:root"}`) ||
		r.Metadata[awsiam.MetaMaxSessionSeconds] != "3600" || r.Tags["managed-by"] != "terraform" || r.ProviderIDs[awsiam.IDName] != "Admin" {
		t.Fatalf("role %+v", r)
	}
	if p := m[awsiam.PolicyKey(acct, x.pol.ARN)]; p.Metadata[awsiam.MetaPolicyDocument] != readS3 || p.Metadata[awsiam.MetaPolicyDefaultVersion] != "v1" ||
		p.Metadata[awsiam.MetaBrokerOwned] != "false" {
		t.Fatalf("policy %+v", p)
	}
	if _, ok := m[awsiam.PolicyKey(acct, x.ro.ARN)]; !ok {
		t.Fatal("attached AWS managed policy not discovered")
	}
	if _, ok := m[awsiam.AccountKey(acct)]; !ok {
		t.Fatal("account resource missing")
	}
	broker := 0
	for _, r := range rs {
		if r.Metadata[awsiam.MetaBrokerOwned] == "true" {
			broker++
		}
	}
	if broker != 1 {
		t.Fatalf("%d broker-owned policies discovered, want 1", broker)
	}
	for _, edge := range []string{
		"aws/" + acct + "/iam/group-member/Devs/bob",
		"aws/" + acct + "/iam/user-policy/bob/" + x.ro.ARN,
		"aws/" + acct + "/iam/group-policy/Devs/" + x.ro.ARN,
		"aws/" + acct + "/iam/role-policy/Admin/" + x.pol.ARN,
	} {
		r, ok := m[edge]
		e, _ := awsiam.ParseEdgeKey(edge)
		if !ok || r.Kind != "edge" || !slices.Equal(r.ParentKeys, e.ParentKeys()) {
			t.Errorf("edge %s: %+v", edge, r)
		}
	}
	if g := m[awsiam.GroupKey(acct, "Devs")]; !strings.Contains(g.Metadata[awsiam.MetaInlinePolicies], "logs") {
		t.Fatalf("group %+v", g)
	}
}

// A realistically sized account is discovered in bounded chunks: each chunk is at most one IAM listing page
// (DiscoverPageSize items plus their reads), the cursor resumes on a fresh adapter, and the chunks add up to the
// whole account.
func TestDiscoverPages(t *testing.T) {
	ctx := context.Background()
	f := iamfake.New(acct)
	const n = 2*awsiam.DiscoverPageSize + 5
	for i := range n {
		u := f.AddUser(fmt.Sprintf("user%02d", i), nil)
		g := f.AddGroup(fmt.Sprintf("group%02d", i))
		f.AddRole(fmt.Sprintf("role%02d", i), "/", trustDoc(`{"Service":"ec2.amazonaws.com"}`), 3600)
		p := f.AddPolicy(fmt.Sprintf("pol%02d", i), readS3, false)
		f.Mutate(func(*iamfake.State) { g.Members, u.Attached = []string{u.Name}, []string{p.ARN} })
	}
	scope := providers.Scope{Provider: domain.ProviderAWS, ScopeKey: acct}
	lists := []string{"ListUsers", "ListGroups", "ListRoles", "ListPolicies"}
	calls := func() (c []int) {
		for _, m := range lists {
			c = append(c, f.Calls(m))
		}
		return c
	}
	seen := map[string]bool{}
	cursor, chunks := "", 0
	for {
		before := calls()
		rs, next, err := awsiam.New(acct, f).Discover(ctx, scope, cursor) // stateless: any adapter resumes the cursor
		if err != nil {
			t.Fatalf("chunk %d: %v", chunks, err)
		}
		listed := 0
		for i, c := range calls() {
			listed += c - before[i]
		}
		resources := 0
		for _, r := range rs {
			if seen[r.Key] {
				t.Fatalf("chunk %d repeats %s", chunks, r.Key)
			}
			seen[r.Key] = true
			if r.Kind == "resource" && r.Key != awsiam.AccountKey(acct) {
				resources++
			}
		}
		if listed != 1 || resources > awsiam.DiscoverPageSize {
			t.Fatalf("chunk %d: %d listing calls, %d resources", chunks, listed, resources)
		}
		chunks++
		if next == "" {
			break
		}
		cursor = next
	}
	all, err := providers.DiscoverAll(ctx, awsiam.New(acct, f), scope)
	if err != nil {
		t.Fatal(err)
	}
	// 1 account + n each of users, groups, roles, policies; edges: n memberships + n user-policy attachments.
	// Chunks: 3 pages of each of the four listings plus one (empty) page of attached AWS managed policies.
	if want := 1 + 4*n + 2*n; len(all) != want || len(seen) != want || chunks != 4*3+1 {
		t.Fatalf("%d resources in one pass, %d over %d chunks, want %d over 13", len(all), len(seen), chunks, want)
	}
	if _, _, err := awsiam.New(acct, f).Discover(ctx, scope, "not a cursor"); !permanent(err) {
		t.Fatalf("bad cursor: %v, want permanent", err)
	}
}

func TestReconcile(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	op := x.op(providers.OpApply, customEdge(t, custom), entCustom)
	if _, err := x.p.Apply(ctx, op); err != nil {
		t.Fatal(err)
	}
	scope := providers.Scope{Provider: domain.ProviderAWS, ScopeKey: acct}
	if d, err := x.p.Reconcile(ctx, scope); err != nil || len(d) != 0 {
		t.Fatalf("clean account: %+v %v", d, err)
	}
	var arn string
	x.f.Mutate(func(s *iamfake.State) {
		for k, p := range s.Policies {
			if p.Path == awsiam.PolicyPath {
				arn = k
			}
		}
		s.Groups["Devs"].Attached = append(s.Groups["Devs"].Attached, arn) // someone else reuses our policy
	})
	x.f.AddPolicyVersion(arn, custom)
	writes := x.f.Writes()
	d, err := x.p.Reconcile(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, df := range d {
		kinds = append(kinds, df.Kind)
		if df.EdgeKey != awsiam.PolicyKey(acct, arn) {
			t.Errorf("difference key %s", df.EdgeKey)
		}
	}
	slices.Sort(kinds)
	if !slices.Equal(kinds, []string{awsiam.DriftExternalAttachment, awsiam.DriftExtraPolicyVersions}) {
		t.Fatalf("differences %v", kinds)
	}
	if x.f.Writes() != writes {
		t.Fatal("reconcile wrote")
	}
	x.f.Mutate(func(s *iamfake.State) {
		s.Users["alice"].Attached, s.Groups["Devs"].Attached = nil, nil
	})
	if d, _ := x.p.Reconcile(ctx, scope); len(d) != 2 || !slices.ContainsFunc(d, func(df providers.Difference) bool { return df.Kind == awsiam.DriftOrphanPolicy }) {
		t.Fatalf("orphan not reported: %+v", d)
	}
}

func TestSimulator(t *testing.T) {
	x := newFixture(t)
	x.f.Simulate(func(action, _ string) string {
		if action == "s3:getobject" {
			return "implicitDeny"
		}
		return "allowed"
	})
	d, _ := iampolicy.Parse(readS3)
	w := iampolicy.Simulate(context.Background(), x.p, d, iampolicy.Analyze(d, nil))
	if len(w) != 1 || w[0].Code != iampolicy.WarnSimulatorDenied {
		t.Fatalf("warnings %+v", w)
	}
}

// ID-003 / Codex P3 H4: UserIs binds ARN and unique ID; a user deleted and
// recreated under the same ARN is not the mapped principal.
func TestUserIs(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t)
	arn := "arn:aws:iam::" + acct + ":user/alice"
	if ok, err := x.p.UserIs(ctx, "alice", arn, x.alice.ID); err != nil || !ok {
		t.Fatalf("UserIs = %v, %v", ok, err)
	}
	if ok, _ := x.p.UserIs(ctx, "alice", "arn:aws:iam::"+acct+":user/ops/alice", x.alice.ID); ok {
		t.Fatal("ARN mismatch accepted")
	}
	x.f.DeleteUser("alice")
	if ok, err := x.p.UserIs(ctx, "alice", arn, x.alice.ID); err != nil || ok {
		t.Fatalf("deleted user: %v, %v", ok, err)
	}
	x.f.AddUser("alice", nil)
	if ok, err := x.p.UserIs(ctx, "alice", arn, x.alice.ID); err != nil || ok {
		t.Fatalf("recreated user accepted: %v, %v", ok, err)
	}
}
