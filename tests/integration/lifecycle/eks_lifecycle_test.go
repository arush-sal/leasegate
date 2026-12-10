//go:build integration

package lifecycle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/awsiam/iamfake"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/eks/ekfake"
	"github.com/arush-sal/leasegate/internal/webui"
	"github.com/arush-sal/leasegate/policies"
)

const (
	ekRegion = "us-east-1"
	aliceARN = "arn:aws:iam::" + awsAcct + ":user/alice"
	viewARN  = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
	editARN  = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"
)

// The Phase 3 parity test (exit gate PENDING-SANDBOX): an EKS request goes
// API -> approval -> real worker and production policy -> eks adapter over
// ekfake (no AWS call) -> broker-created entry + association -> ACTIVE ->
// expiry -> disassociate + delete entry -> REVOKED. A preexisting entry keeps
// everything but the broker association; an incompatible overlapping scope,
// a node entry and a tag-protected cluster are refused with no write.
func TestEKSRequestApproveActiveExpireRevoked(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	iamf := iamfake.New(awsAcct)
	alice := iamf.AddUser("alice", nil)
	f := ekfake.New(awsAcct, ekRegion)
	f.AddCluster("prod", eks.AuthModeAPIAndConfig, nil)
	f.AddCluster("shared", eks.AuthModeAPI, nil)
	f.AddEntry("shared", aliceARN, eks.EntryTypeStandard, map[string]string{"team": "platform"}) // preexisting, not ours
	f.Associate("shared", aliceARN, editARN, types.AccessScope{Type: types.AccessScopeTypeNamespace, Namespaces: []string{"team-a"}})
	f.AddCluster("nodes", eks.AuthModeAPI, nil)
	f.AddEntry("nodes", aliceARN, "EC2_LINUX", nil)
	f.AddCluster("infra", eks.AuthModeAPI, map[string]string{jobstest.ProtectKey: jobstest.ProtectValue})

	engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	authz := &policy.Authorizer{Engine: engine, Guard: e.Guard()}
	o := jobstest.Fast
	o.ReconcileEvery = 500 * time.Millisecond
	w := e.Worker(o)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: authz}
	e.AWS(w, iamf)
	e.MapIAM(awsiam.UserKey(awsAcct, "alice"), alice.ID)
	cfg := eks.ClusterConfig{AllowedPolicyARNs: []string{viewARN, editARN}, AllowedNamespaces: []string{"team-a", "team-b"},
		AllowClusterScope: true}
	for _, c := range []string{"prod", "shared", "nodes", "infra"} {
		e.EKS(w, f, awsAcct, ekRegion, c, cfg)
	}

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
	req := login(t, e, m, "alice", authpolicy.Decision{Requester: true})
	appr := login(t, e, m, "approver", authpolicy.Decision{Approver: true, Groups: []string{"group:platform-approvers@example.com"}})
	jobstest.Start(t, w)

	edge := func(cluster, policy string) string {
		return eks.Edge{Account: awsAcct, Region: ekRegion, Cluster: cluster, PrincipalARN: aliceARN, PolicyARN: policy}.Key()
	}
	body := func(edge, perm, namespaces string, secs int) string {
		ent := `{"kind":"` + eks.KindAccessPolicy + `","permission":"` + perm + `"`
		if namespaces != "" {
			ent += `,"eks":{"namespaces":` + namespaces + `}`
		}
		return `{"provider":"eks","edge_key":"` + edge + `","entitlement":` + ent + `},"reason":"e2e","duration_seconds":` + strconv.Itoa(secs) + `}`
	}
	approve := func(b string) uuid.UUID {
		t.Helper()
		id := req.post(t, srv.URL+"/api/v1/requests", b)["request_id"].(string)
		a := appr.post(t, srv.URL+"/api/v1/requests/"+id+"/approve", `{"version":1}`)
		return uuid.MustParse(a["grant_id"].(string))
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}

	// Broker-created entry + association, then expiry removes both.
	g := approve(body(edge("prod", viewARN), eks.PermNamespace, `["team-a"]`, 3))
	e.WaitState(g, domain.GrantActive, 20*time.Second)
	en := f.Entry("prod", aliceARN)
	if en == nil || en.Tags[eks.TagOwner] != eks.TagOwnerValue || en.Assoc[viewARN] == nil ||
		en.Assoc[viewARN].Scope.Type != types.AccessScopeTypeNamespace {
		t.Fatalf("prod entry after ACTIVE: %+v", en)
	}
	e.WaitState(g, domain.GrantRevoked, 30*time.Second)
	eventually("broker-created entry not deleted after REVOKED", func() bool { return f.Entry("prod", aliceARN) == nil })
	e.VerifyChain("grant", g)

	// Preexisting entry: the broker association is added, then removed on
	// expiry; the entry, its tags and the external association stay.
	g = approve(body(edge("shared", viewARN), eks.PermNamespace, `["team-a"]`, 3))
	e.WaitState(g, domain.GrantActive, 20*time.Second)
	if en := f.Entry("shared", aliceARN); en == nil || en.Assoc[viewARN] == nil {
		t.Fatalf("shared entry after ACTIVE: %+v", en)
	}
	e.WaitState(g, domain.GrantRevoked, 30*time.Second)
	en = f.Entry("shared", aliceARN)
	if en == nil || en.Tags["team"] != "platform" || en.Assoc[viewARN] != nil || en.Assoc[editARN] == nil {
		t.Fatalf("preexisting entry not preserved: %+v", en)
	}
	if c, d := f.Calls("CreateAccessEntry"), f.Calls("DeleteAccessEntry"); c != 1 || d != 1 {
		t.Fatalf("CreateAccessEntry=%d DeleteAccessEntry=%d, want 1/1 (prod only)", c, d)
	}

	// Refused at the API with no provider write.
	writes := f.Writes()
	for name, c := range map[string]struct{ body, code string }{
		"incompatible overlapping scope": {body(edge("shared", editARN), eks.PermCluster, "", 60), "SCOPE_CONFLICT"},
		"node entry":                     {body(edge("nodes", viewARN), eks.PermNamespace, `["team-a"]`, 60), "OUT_OF_SCOPE"},
		"protected cluster":              {body(edge("infra", viewARN), eks.PermNamespace, `["team-a"]`, 60), "PROTECTED_TERRAFORM"},
	} {
		if status, out := req.do(t, http.MethodPost, srv.URL+"/api/v1/requests", c.body); status < 400 || out["code"] != c.code {
			t.Errorf("%s: %d %v, want %s", name, status, out, c.code)
		}
	}
	if f.Writes() != writes {
		t.Fatalf("%d EKS writes on refused targets", f.Writes()-writes)
	}
}
