//go:build integration

package lifecycle

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/awsiam/iamfake"
	"github.com/arush-sal/leasegate/internal/webui"
	"github.com/arush-sal/leasegate/policies"
)

const (
	awsAcct   = "111122223333"
	customDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::reports"}]}`
)

// The Phase 2 parity test: an IAM request goes API -> approval (bound to the
// review digest) -> real worker and production policy -> awsiam adapter over
// iamfake (no AWS call) -> ACTIVE -> expiry -> REVOKED, with the shared
// broker policy refcounted, preexisting membership preserved and a
// tag-protected role refused.
func TestAWSRequestApproveActiveExpireRevoked(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	f := iamfake.New(awsAcct)
	alice := f.AddUser("alice", nil)
	f.AddGroup("Devs")
	f.Mutate(func(s *iamfake.State) { s.Groups["Devs"].Members = []string{"alice"} }) // preexisting, not ours
	infra := f.AddRole("Infra", "/", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::`+
		awsAcct+`:root"},"Action":"sts:AssumeRole"}]}`, 3600)
	infra.Tags = map[string]string{jobstest.ProtectKey: jobstest.ProtectValue}

	engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	authz := &policy.Authorizer{Engine: engine, Guard: e.Guard()}
	o := jobstest.Fast
	o.ReconcileEvery = 500 * time.Millisecond
	w := e.Worker(o)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: authz}
	e.AWS(w, f) // approved scope, discovery through the adapter, admin selection
	e.MapIAM(awsiam.UserKey(awsAcct, "alice"), alice.ID)

	ins, err := jobs.NewInsertClient(e.Pool)
	if err != nil {
		t.Fatal(err)
	}
	pol := authpolicy.New(authpolicy.Config{CacheTTL: time.Hour}, &authpolicy.FakeGroupVerifier{})
	m := session.NewManager(e.Store, nil, pol, session.Config{IdleTTL: time.Hour, AbsoluteTTL: time.Hour},
		&url.URL{Scheme: "http", Host: "127.0.0.1"}, nil, nil)
	auth := http.NewServeMux()
	m.Routes(auth)
	ui, _ := webui.FS()
	srv := httptest.NewServer(httpserver.New(httpserver.Config{Version: "test", UIMode: webui.Mode, UI: ui, Auth: auth,
		API: api.New(api.Deps{Store: e.Store, Authz: authz, Jobs: ins, Sessions: m, UIMode: webui.Mode, WritesPerMinute: 100})}))
	t.Cleanup(srv.Close)
	req := login(t, e, m, "alice", authpolicy.Decision{Requester: true}) // e.User, the mapped identity
	appr := login(t, e, m, "approver", authpolicy.Decision{Approver: true, Groups: []string{"group:platform-approvers@example.com"}})
	jobstest.Start(t, w)

	body := func(edge, kind, perm, iam string, secs int) string {
		ent := `{"kind":"` + kind + `","permission":"` + perm + `"`
		if iam != "" {
			ent += `,"iam":` + iam
		}
		return `{"provider":"aws","edge_key":"` + edge + `","entitlement":` + ent + `},"reason":"e2e","duration_seconds":` + strconv.Itoa(secs) + `}`
	}
	// approve binds the digest the approver reads on the request.
	approve := func(edge, kind, perm, iam string, secs int) uuid.UUID {
		t.Helper()
		return approveExisting(t, appr, srv.URL, req.post(t, srv.URL+"/api/v1/requests", body(edge, kind, perm, iam, secs))["request_id"].(string))
	}

	// Shared broker-created temporary policy: two grants, one policy, deleted
	// only after the last grant ends.
	d, err := iampolicy.Parse(customDoc)
	if err != nil {
		t.Fatal(err)
	}
	custom := "aws/" + awsAcct + "/iam/" + string(awsiam.EdgeCustomPolicy) + "/alice/" + strings.TrimPrefix(d.Hash, "sha256:")
	ce, _ := awsiam.ParseEdgeKey(custom)
	arn := awsiam.BrokerPolicyARN(ce, alice.ID)
	dj, _ := json.Marshal(customDoc)
	docJSON := `{"policy_document":` + string(dj) + `}`
	short := approve(custom, awsiam.KindCustomPolicy, awsiam.PermAttach, docJSON, 2)
	long := approve(custom, awsiam.KindCustomPolicy, awsiam.PermAttach, docJSON, 6)
	e.WaitState(short, domain.GrantActive, 20*time.Second)
	e.WaitState(long, domain.GrantActive, 20*time.Second)
	attached := func() (yes bool) {
		f.Mutate(func(s *iamfake.State) { yes = slices.Contains(s.Users["alice"].Attached, arn) })
		return yes
	}
	if f.Policy(arn) == nil || !attached() || f.Calls("CreatePolicy") != 1 {
		t.Fatalf("broker policy present=%v attached=%v CreatePolicy=%d", f.Policy(arn) != nil, attached(), f.Calls("CreatePolicy"))
	}
	e.WaitState(short, domain.GrantReleased, 30*time.Second)
	if f.Policy(arn) == nil || !attached() {
		t.Fatal("first expiry removed the shared broker policy")
	}
	e.WaitState(long, domain.GrantRevoked, 30*time.Second)
	if f.Policy(arn) != nil || attached() {
		t.Fatal("broker policy left after the last grant was REVOKED")
	}
	if n := e.Count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = $1 AND allow AND bundle_sha256 = $2`,
		jobs.EntrypointProvision, engine.Digest()); n != 2 {
		t.Fatalf("%d provision decisions from the real bundle", n)
	}
	e.VerifyChain("grant", long)

	// Preexisting membership: observed, never owned, never removed.
	writes := f.Writes()
	member := "aws/" + awsAcct + "/iam/" + string(awsiam.EdgeGroupMember) + "/Devs/alice"
	g := approve(member, awsiam.KindGroupMember, awsiam.PermMember, "", 60)
	e.WaitState(g, domain.GrantBlocked, 20*time.Second)
	if _, r := e.State(g); r != string(domain.ReasonAlreadyHasAccess) {
		t.Fatalf("preexisting membership grant reason %q", r)
	}
	if n := e.Count(`SELECT count(*) FROM provider_assignments WHERE edge_key = $1 AND (broker_created OR removable)`, member); n != 0 {
		t.Fatalf("%d owned assignments on preexisting membership", n)
	}

	// TF-001: the tag-protected role is never a grant target.
	role := "aws/" + awsAcct + "/iam/" + string(awsiam.EdgeRoleAssume) + "/alice/Infra"
	if code, out := req.do(t, http.MethodPost, srv.URL+"/api/v1/requests", body(role, awsiam.KindRoleAssume, awsiam.PermAssume, "", 60)); code != http.StatusForbidden || out["code"] != "PROTECTED_TERRAFORM" {
		t.Fatalf("protected role request = %d %v", code, out)
	}
	f.Mutate(func(s *iamfake.State) {
		if !slices.Contains(s.Groups["Devs"].Members, "alice") {
			t.Error("preexisting membership removed")
		}
	})
	if f.Writes() != writes {
		t.Fatalf("%d IAM writes on preexisting or protected targets", f.Writes()-writes)
	}
}

// approveExisting approves an already-submitted aws request with its digest.
func approveExisting(t *testing.T, appr user, base, id string) uuid.UUID {
	t.Helper()
	code, r := appr.do(t, http.MethodGet, base+"/api/v1/requests/"+id, "")
	rv, _ := r["iam_review"].(map[string]any)
	dg, _ := rv["digest"].(string)
	if code != http.StatusOK || dg == "" {
		t.Fatalf("request read = %d %v", code, r)
	}
	a := appr.post(t, base+"/api/v1/requests/"+id+"/approve", `{"version":1,"acknowledged_review_digest":"`+dg+`"}`)
	return uuid.MustParse(a["grant_id"].(string))
}
