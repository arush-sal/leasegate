//go:build integration

package jobs_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/awsiam/iamfake"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Every test here runs the real worker against PostgreSQL and the AWS IAM
// adapter over iamfake: no AWS call is ever made.

const (
	acct      = "111122223333"
	reportDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::reports/q3.csv"}]}`
	wideDoc   = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	customDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::reports"}]}`
)

var (
	entPolicy = domain.Entitlement{Kind: awsiam.KindUserPolicy, Permission: awsiam.PermAttach}
	entGroup  = domain.Entitlement{Kind: awsiam.KindGroupMember, Permission: awsiam.PermMember}
	entAssume = domain.Entitlement{Kind: awsiam.KindRoleAssume, Permission: awsiam.PermAssume}
	entCustom = domain.Entitlement{Kind: awsiam.KindCustomPolicy, Permission: awsiam.PermAttach,
		IAM: &domain.IAMEntitlement{PolicyDocument: customDoc}}
)

type awsEnv struct {
	*jobstest.Env
	f       *iamfake.Fake
	p       *awsiam.Provider
	w       *jobs.Worker
	authz   *jobstest.Recording
	alice   *iamfake.User
	reports *iamfake.Policy
	wide    *iamfake.Policy
}

func trust(principal string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"}]}`
}

func newAWS(t *testing.T, mapped bool) *awsEnv {
	t.Helper()
	e := jobstest.New(t, "")
	f := iamfake.New(acct)
	a := &awsEnv{Env: e, f: f, authz: &jobstest.Recording{}, alice: f.AddUser("alice", nil)}
	a.reports = f.AddPolicy("ReadReports", reportDoc, false)
	a.wide = f.AddPolicy("Wide", wideDoc, false)
	f.AddGroup("Devs")
	f.Mutate(func(s *iamfake.State) { s.Groups["Devs"].Attached = []string{a.reports.ARN} })
	f.AddRole("Admin", "/", trust(`{"AWS":"arn:aws:iam::`+acct+`:root"}`), 3600)
	f.AddRole("Locked", "/", trust(`{"AWS":"arn:aws:iam::`+acct+`:user/bob"}`), 0)
	tf := f.AddRole("Infra", "/", trust(`{"AWS":"arn:aws:iam::`+acct+`:root"}`), 0)
	tf.Tags = map[string]string{jobstest.ProtectKey: jobstest.ProtectValue}
	a.w = e.Worker(jobstest.Fast)
	a.w.Authorizer = a.authz
	a.p = e.AWS(a.w, f)
	if mapped {
		e.MapIAM(awsiam.UserKey(acct, "alice"), a.alice.ID)
	}
	return a
}

func edgeOf(kind awsiam.EdgeKind, b string) string {
	return "aws/" + acct + "/iam/" + string(kind) + "/" + b
}

func (a *awsEnv) target(edge string) providers.Target {
	e, err := awsiam.ParseEdgeKey(edge)
	if err != nil {
		a.T.Fatal(err)
	}
	return providers.Target{Provider: domain.ProviderAWS, EdgeKey: edge, ResourceKeys: e.ParentKeys(), PrincipalID: a.alice.ID}
}

// grant approves edge for alice bound to the review an approver would see now.
func (a *awsEnv) grant(edge string, ent domain.Entitlement, ack bool) db.Grant {
	a.T.Helper()
	r, err := a.p.Review(context.Background(), a.target(edge), ent)
	if err != nil {
		a.T.Fatal(err)
	}
	return a.IAMGrant(edge, ent, time.Hour, r.Digest, ack)
}

func provision(t *testing.T, w *jobs.Worker, id uuid.UUID) error {
	t.Helper()
	var snooze *river.JobSnoozeError
	for range 200 {
		err := w.Provision(context.Background(), id)
		if !errors.As(err, &snooze) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("provision kept snoozing")
	return nil
}

func (a *awsEnv) want(id uuid.UUID, state domain.GrantState, reason string) {
	a.T.Helper()
	if s, r := a.State(id); s != string(state) || r != reason {
		a.T.Fatalf("grant %s/%s, want %s/%s", s, r, state, reason)
	}
}

func (a *awsEnv) attached(arn string) (yes bool) {
	a.f.Mutate(func(s *iamfake.State) {
		for _, p := range s.Users["alice"].Attached {
			yes = yes || p == arn
		}
	})
	return yes
}

// Apply, verify by readback, revoke, verify by readback (spec 15 Phase 2).
func TestAWSUserPolicyLifecycle(t *testing.T) {
	ctx := context.Background()
	a := newAWS(t, true)
	edge := edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.reports.ARN)
	g := a.grant(edge, entPolicy, false)
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantActive, "")
	if !a.attached(a.reports.ARN) {
		t.Fatal("policy not attached")
	}
	if got := a.Str(`SELECT residual_kind || ':' || residual_max_seconds FROM grants WHERE id = $1`, g.ID); got != "PROPAGATION:0" {
		t.Fatalf("persisted residual %q", got)
	}
	if n := a.Count(`SELECT count(*) FROM provider_assignments WHERE edge_key = $1 AND broker_created AND state = 'PRESENT_VERIFIED'`, edge); n != 1 {
		t.Fatalf("%d owned assignments", n)
	}
	// The provision-time policy saw the live review (T-08 residual included).
	iam := a.authz.Seen[0].IAM
	if iam == nil || iam.Review.Residual.Kind != iampolicy.ResidualPropagation || iam.Review.Changes[0].Operation != awsiam.OpAttachUserPolicy {
		t.Fatalf("provision IAM context %+v", iam)
	}
	if doc := a.Str(`SELECT metadata->>'policy_document' FROM resources WHERE key = $1`, awsiam.PolicyKey(acct, a.reports.ARN)); doc != reportDoc {
		t.Fatalf("discovery metadata %q", doc)
	}
	if err := a.w.Revoke(ctx, g.ID, jobs.RevokeSurrender); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
	if a.attached(a.reports.ARN) {
		t.Fatal("policy still attached after REVOKED")
	}
	a.VerifyChain("grant", g.ID)
}

// T-04: preexisting access is observed, never owned, never removed.
func TestAWSPreexistingNeverOwned(t *testing.T) {
	a := newAWS(t, true)
	a.f.Mutate(func(s *iamfake.State) { s.Users["alice"].Attached = []string{a.reports.ARN} })
	edge := edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.reports.ARN)
	g := a.grant(edge, entPolicy, false)
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantBlocked, string(domain.ReasonAlreadyHasAccess))
	if s := a.Str(`SELECT state||':'||broker_created||':'||removable FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false:false" {
		t.Fatalf("assignment %s", s)
	}
	if a.f.Writes() != 0 || !a.attached(a.reports.ARN) {
		t.Fatalf("writes %d onto preexisting access", a.f.Writes())
	}
}

// T-05: two grants on one broker-created membership: the first revoke keeps
// it for the second; the last revoke removes it.
func TestAWSSharedMembership(t *testing.T) {
	ctx := context.Background()
	a := newAWS(t, true)
	edge := edgeOf(awsiam.EdgeGroupMember, "Devs/alice")
	g1, g2 := a.grant(edge, entGroup, false), a.grant(edge, entGroup, false)
	for _, g := range []db.Grant{g1, g2} {
		if err := provision(t, a.w, g.ID); err != nil {
			t.Fatal(err)
		}
		a.want(g.ID, domain.GrantActive, "")
	}
	if n := a.f.Calls("AddUserToGroup"); n != 1 {
		t.Fatalf("AddUserToGroup %d, want 1", n)
	}
	member := func() (in bool) {
		a.f.Mutate(func(s *iamfake.State) { in = strings.Contains(strings.Join(s.Groups["Devs"].Members, ","), "alice") })
		return in
	}
	if err := a.w.Revoke(ctx, g1.ID, jobs.RevokeSurrender); err != nil {
		t.Fatal(err)
	}
	a.want(g1.ID, domain.GrantReleased, string(domain.ReasonReleasedShared))
	if !member() {
		t.Fatal("first revoke removed the shared membership")
	}
	if err := a.w.Revoke(ctx, g2.ID, jobs.RevokeSurrender); err != nil {
		t.Fatal(err)
	}
	a.want(g2.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
	if member() {
		t.Fatal("last revoke left the membership")
	}
}

// T-06: trust that does not admit the account never becomes a grant; T-08:
// a role grant discloses the role's session window.
func TestAWSRoleAssume(t *testing.T) {
	ctx := context.Background()
	a := newAWS(t, true)
	locked := a.grant(edgeOf(awsiam.EdgeRoleAssume, "alice/Locked"), entAssume, true)
	if err := provision(t, a.w, locked.ID); err != nil {
		t.Fatal(err)
	}
	a.want(locked.ID, domain.GrantBlocked, string(domain.ReasonExternalPrerequisite))
	if a.f.Writes() != 0 {
		t.Fatal("rejected trust led to a write")
	}

	g := a.grant(edgeOf(awsiam.EdgeRoleAssume, "alice/Admin"), entAssume, false)
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantActive, "")
	r := a.authz.Seen[len(a.authz.Seen)-1].IAM.Review
	if r.Trust == nil || r.Trust.Verdict != iampolicy.TrustDelegatesToAccount || r.Residual.Kind != iampolicy.ResidualSTSSession ||
		r.Residual.MaxSeconds != 3600 {
		t.Fatalf("review %+v", r)
	}
	// IAM-005: the review's bound is persisted on the grant and frozen once active (the role's limit may change later).
	if got := a.Str(`SELECT residual_kind || ':' || residual_max_seconds FROM grants WHERE id = $1`, g.ID); got != "STS_SESSION:3600" {
		t.Fatalf("persisted residual %q", got)
	}
	if _, err := a.Pool.Exec(ctx, `UPDATE grants SET residual_max_seconds = 60 WHERE id = $1`, g.ID); err == nil {
		t.Fatal("residual bound changed after activation")
	}
	if err := a.w.Revoke(ctx, g.ID, jobs.RevokeSurrender); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
}

// TF-001: a role carrying the protect tag is never a grant target.
func TestAWSProtectedRole(t *testing.T) {
	a := newAWS(t, true)
	g := a.grant(edgeOf(awsiam.EdgeRoleAssume, "alice/Infra"), entAssume, false)
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantBlocked, string(domain.ReasonProtectedTerraform))
	if a.f.Writes() != 0 {
		t.Fatal("protected target written")
	}
}

// T-07 / IAM-003: the approval binds the exact review; changed evidence or a
// missing acknowledgment blocks before any write.
func TestAWSReviewBinding(t *testing.T) {
	a := newAWS(t, true)
	edge := edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.reports.ARN)
	g := a.grant(edge, entPolicy, false)
	a.f.AddPolicyVersion(a.reports.ARN, wideDoc) // the policy widened after approval
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantBlocked, string(domain.ReasonScopeConflict))

	wide := edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.wide.ARN)
	noAck := a.grant(wide, entPolicy, false)
	if err := provision(t, a.w, noAck.ID); err != nil {
		t.Fatal(err)
	}
	a.want(noAck.ID, domain.GrantBlocked, string(domain.ReasonScopeConflict))

	none := a.IAMGrant(wide, entPolicy, time.Hour, "", false) // approval without any digest
	if err := provision(t, a.w, none.ID); err != nil {
		t.Fatal(err)
	}
	a.want(none.ID, domain.GrantBlocked, string(domain.ReasonScopeConflict))
	if a.f.Writes() != 0 {
		t.Fatal("unbound review led to a write")
	}

	acked := a.grant(wide, entPolicy, true)
	if err := provision(t, a.w, acked.ID); err != nil {
		t.Fatal(err)
	}
	a.want(acked.ID, domain.GrantActive, "")
	if iam := a.authz.Seen[len(a.authz.Seen)-1].IAM; !iam.Acknowledged || !iam.Review.RequiresAck {
		t.Fatalf("IAM context %+v", iam)
	}
}

// ID-003: no active mapping, or a recreated same-name user, never gets access.
func TestAWSPrincipalMapping(t *testing.T) {
	a := newAWS(t, false)
	edge := edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.reports.ARN)
	g := a.IAMGrant(edge, entPolicy, time.Hour, "sha256:"+strings.Repeat("0", 64), false)
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantBlocked, string(domain.ReasonExternalPrerequisite))

	a.MapIAM(awsiam.UserKey(acct, "alice"), a.alice.ID)
	g2 := a.grant(edge, entPolicy, false)
	a.f.DeleteUser("alice")
	a.f.AddUser("alice", nil)
	if err := provision(t, a.w, g2.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g2.ID, domain.GrantBlocked, string(domain.ReasonExternalPrerequisite))
	if a.f.Writes() != 0 {
		t.Fatal("unmapped principal written")
	}
}

// IAM-004: the broker-owned temporary policy carries the APPLY operation as
// creation evidence and is deleted after the last reference.
func TestAWSCustomPolicyLifecycle(t *testing.T) {
	ctx := context.Background()
	a := newAWS(t, true)
	d, _ := iampolicy.Parse(customDoc)
	edge := edgeOf(awsiam.EdgeCustomPolicy, "alice/"+strings.TrimPrefix(d.Hash, "sha256:"))
	g := a.grant(edge, entCustom, false)
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantActive, "")
	e, _ := awsiam.ParseEdgeKey(edge)
	arn := awsiam.BrokerPolicyARN(e, a.alice.ID)
	pol := a.f.Policy(arn)
	op := a.Str(`SELECT created_by_operation_id::text FROM provider_assignments WHERE edge_key = $1`, edge)
	if pol == nil || pol.Tags[awsiam.TagOperation] != op || !a.attached(arn) {
		t.Fatalf("broker policy %+v, owned by operation %s", pol, op)
	}
	if err := a.w.Revoke(ctx, g.ID, jobs.RevokeSurrender); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
	if a.f.Policy(arn) != nil {
		t.Fatal("broker policy not deleted")
	}
}

// lagRevoke is IAM eventual consistency after a detach: the first n revoke
// readbacks still show the edge.
type lagRevoke struct {
	providers.Provider
	n *int
}

func (l lagRevoke) VerifyRevoke(ctx context.Context, op providers.Operation) (providers.Verification, error) {
	v, err := l.Provider.VerifyRevoke(ctx, op)
	if *l.n > 0 {
		*l.n--
		v.Present = true
	}
	return v, err
}

// T-26: a successful detach whose readback still shows the edge is not
// REVOKED; the retry verifies and only then revokes.
func TestAWSRevokeReadbackLag(t *testing.T) {
	ctx := context.Background()
	a := newAWS(t, true)
	g := a.grant(edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.reports.ARN), entPolicy, false)
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	n := 1
	a.w.Providers[domain.ProviderAWS] = lagRevoke{a.p, &n}
	if err := a.w.Revoke(ctx, g.ID, jobs.RevokeSurrender); !errors.Is(err, jobs.ErrStillPresent) {
		t.Fatalf("err %v, want ErrStillPresent", err)
	}
	if s, _ := a.State(g.ID); s == string(domain.GrantRevoked) {
		t.Fatal("REVOKED on a readback that still shows the edge")
	}
	if err := a.w.Revoke(ctx, g.ID, ""); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
}

// outOfBand attaches the policy right after preflight (a stale database
// view: the live provider is newer).
type outOfBand struct {
	*awsiam.Provider
	after func()
}

func (o outOfBand) Preflight(ctx context.Context, p providers.Plan) (providers.Evidence, error) {
	ev, err := o.Provider.Preflight(ctx, p)
	o.after()
	return ev, err
}

// T-30 / SEC-003: live state newer than the database is read back before any
// write and never adopted or rolled back destructively.
func TestAWSNewerLiveStateNeverAdopted(t *testing.T) {
	a := newAWS(t, true)
	g := a.grant(edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.reports.ARN), entPolicy, false)
	a.w.Providers[domain.ProviderAWS] = outOfBand{a.p, func() {
		a.f.Mutate(func(s *iamfake.State) { s.Users["alice"].Attached = []string{a.reports.ARN} })
	}}
	var cancel *river.JobCancelError
	if err := provision(t, a.w, g.ID); !errors.As(err, &cancel) {
		t.Fatalf("want hold, got %v", err)
	}
	a.want(g.ID, domain.GrantProvisioning, string(domain.ReasonAmbiguousOwnership))
	if a.f.Writes() != 0 || !a.attached(a.reports.ARN) {
		t.Fatal("out-of-band attachment written over or removed")
	}
}

// Reconcile records broker-policy drift once, read-only.
func TestAWSProviderDrift(t *testing.T) {
	ctx := context.Background()
	a := newAWS(t, true)
	d, _ := iampolicy.Parse(customDoc)
	edge := edgeOf(awsiam.EdgeCustomPolicy, "alice/"+strings.TrimPrefix(d.Hash, "sha256:"))
	g := a.grant(edge, entCustom, false)
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	e, _ := awsiam.ParseEdgeKey(edge)
	arn := awsiam.BrokerPolicyARN(e, a.alice.ID)
	a.f.Mutate(func(s *iamfake.State) { s.Groups["Devs"].Attached = append(s.Groups["Devs"].Attached, arn) })
	writes := a.f.Writes()
	for want := range []int{1, 0} {
		n, err := a.w.ProviderDrift(ctx)
		if err != nil || n != 1-want {
			t.Fatalf("pass %d: %d new drift events, %v", want, n, err)
		}
	}
	if k := a.Str(`SELECT kind FROM drift_events WHERE edge_key = $1`, awsiam.PolicyKey(acct, arn)); k != awsiam.DriftExternalAttachment {
		t.Fatalf("drift kind %q", k)
	}
	if a.f.Writes() != writes {
		t.Fatal("drift scan wrote")
	}
}

// afterApply runs after the adapter's Apply returns (a crash window).
type afterApply struct {
	*awsiam.Provider
	after func()
}

func (o afterApply) Apply(ctx context.Context, op providers.Operation) (providers.OperationResult, error) {
	res, err := o.Provider.Apply(ctx, op)
	o.after()
	return res, err
}

func (a *awsEnv) customGrant() (db.Grant, string, string) {
	d, _ := iampolicy.Parse(customDoc)
	edge := edgeOf(awsiam.EdgeCustomPolicy, "alice/"+strings.TrimPrefix(d.Hash, "sha256:"))
	e, _ := awsiam.ParseEdgeKey(edge)
	return a.grant(edge, entCustom, false), edge, awsiam.BrokerPolicyARN(e, a.alice.ID)
}

// Codex P2 H2: a broker policy's operation tag proves the policy, not the
// attachment. LeaseGate created the policy, the attach never happened, and
// someone else attached it: recovery holds the edge, never claims it.
func TestAWSPolicyTagNeverProvesAttachment(t *testing.T) {
	a := newAWS(t, true)
	g, _, arn := a.customGrant()
	a.f.Fail("AttachUserPolicy", errors.New("connection reset")) // transient: crash after CreatePolicy
	a.w.Providers[domain.ProviderAWS] = afterApply{a.p, func() {
		a.f.Mutate(func(s *iamfake.State) { s.Users["alice"].Attached = []string{arn} })
	}}
	if err := provision(t, a.w, g.ID); err == nil {
		t.Fatal("want the transient attach failure")
	}
	var cancel *river.JobCancelError
	if err := provision(t, a.w, g.ID); !errors.As(err, &cancel) {
		t.Fatalf("want hold, got %v", err)
	}
	a.want(g.ID, domain.GrantProvisioning, string(domain.ReasonAmbiguousOwnership))
	if n := a.Count(`SELECT count(*) FROM provider_assignments WHERE broker_created`); n != 0 || !a.attached(arn) {
		t.Fatalf("%d owned assignments; attached %t", n, a.attached(arn))
	}
}

// Codex P2 H3: the review is rebuilt and bound to the approval before every
// APPLY, not only at preflight.
func TestAWSReviewRecheckedAtApply(t *testing.T) {
	a := newAWS(t, true)
	g := a.grant(edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.reports.ARN), entPolicy, false)
	a.w.Providers[domain.ProviderAWS] = outOfBand{a.p, func() { a.f.AddPolicyVersion(a.reports.ARN, wideDoc) }}
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantBlocked, string(domain.ReasonScopeConflict))
	if a.f.Writes() != 0 || a.Str(`SELECT state FROM provider_operations WHERE grant_id = $1`, g.ID) != "NOT_APPLIED" {
		t.Fatal("broadened policy attached without acknowledgment")
	}
}

// Codex P2 H4: APPLY needs the beneficiary's mapping active now and naming
// the principal recorded at preflight.
func TestAWSApplyRequiresActiveMapping(t *testing.T) {
	ctx := context.Background()
	a := newAWS(t, true)
	g := a.grant(edgeOf(awsiam.EdgeUserPolicy, "alice/"+a.reports.ARN), entPolicy, false)
	a.w.Providers[domain.ProviderAWS] = outOfBand{a.p, func() {
		if _, err := a.Pool.Exec(ctx, `UPDATE identity_mappings SET status = 'revoked' WHERE identity_id = $1`, a.User); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Pool.Exec(ctx, `INSERT INTO identity_mappings (identity_id, provider, provider_principal_id,
			provider_principal_name, verification_method, reviewer_id, proof_at, status)
			VALUES ($1, 'aws', $2, $3, 'admin_review', $1, now(), 'active')`, a.Admin, a.alice.ID, awsiam.UserKey(acct, "alice")); err != nil {
			t.Fatal(err)
		}
	}}
	if err := provision(t, a.w, g.ID); err != nil {
		t.Fatal(err)
	}
	a.want(g.ID, domain.GrantBlocked, string(domain.ReasonExternalPrerequisite))
	if a.f.Writes() != 0 {
		t.Fatal("revoked mapping granted")
	}
}

// Codex P2 H1: a discovered broker policy that is tag-protected or
// admin-excluded is never detached or deleted.
func TestAWSProtectedBrokerPolicyNeverRemoved(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"tag", "EXCLUDED"} {
		t.Run(mode, func(t *testing.T) {
			a := newAWS(t, true)
			g, _, arn := a.customGrant()
			if err := provision(t, a.w, g.ID); err != nil {
				t.Fatal(err)
			}
			a.want(g.ID, domain.GrantActive, "")
			if mode == "tag" {
				a.f.Mutate(func(s *iamfake.State) { s.Policies[arn].Tags[jobstest.ProtectKey] = jobstest.ProtectValue })
			}
			a.Rediscover(a.w)
			if mode == "EXCLUDED" {
				a.Select(awsiam.PolicyKey(acct, arn), "EXCLUDED")
			}
			writes := a.f.Writes()
			_ = a.w.Revoke(ctx, g.ID, jobs.RevokeSurrender)
			if _, r := a.State(g.ID); r != string(domain.ReasonRevokeGuardDenied) {
				t.Fatalf("reason %q, want %s", r, domain.ReasonRevokeGuardDenied)
			}
			if a.f.Writes() != writes || a.f.Policy(arn) == nil || !a.attached(arn) {
				t.Fatal("protected broker policy touched")
			}
			// rc.6: force cannot remove only the attachment (the adapter would
			// delete the policy with it), so it refuses and leaves it.
			force := jobs.RevokeArgs{GrantID: g.ID, Op: jobs.RevokeForce, Force: true, Operator: &a.Admin, Reason: "incident"}
			var cancel *river.JobCancelError
			if err := a.w.RevokeJob(ctx, force); !errors.As(err, &cancel) {
				t.Fatalf("force = %v, want refusal", err)
			}
			if a.f.Writes() != writes || a.f.Policy(arn) == nil || !a.attached(arn) {
				t.Fatal("force touched the protected broker policy")
			}
			if c := a.Str(`SELECT payload->>'code' FROM audit_events WHERE entity_id = $1 AND action = 'grant.force_revoke.refused'`, g.ID); c != jobs.RefusedDeltaUnsupported {
				t.Fatalf("refusal code %q", c)
			}
		})
	}
}
