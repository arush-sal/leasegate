//go:build integration

package lifecycle

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/webui"
	"github.com/arush-sal/leasegate/policies"
)

// portal is the real public handler plus a running worker over the mock provider.
type portal struct {
	e      *jobstest.Env
	m      *session.Manager
	url    string
	worker *jobs.Worker
}

func newPortal(t *testing.T, mut func(*api.Deps)) *portal {
	t.Helper()
	ctx := context.Background()
	e := jobstest.New(t, "")
	ins, err := jobs.NewInsertClient(e.Pool)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	authz := &policy.Authorizer{Engine: engine, Guard: e.Guard()}
	pol := authpolicy.New(authpolicy.Config{CacheTTL: time.Hour}, &authpolicy.FakeGroupVerifier{})
	m := session.NewManager(e.Store, nil, pol, session.Config{IdleTTL: time.Hour, AbsoluteTTL: time.Hour},
		&url.URL{Scheme: "http", Host: "127.0.0.1"}, nil, nil)
	auth := http.NewServeMux()
	m.Routes(auth)
	d := api.Deps{Store: e.Store, Authz: authz, Jobs: ins, Sessions: m, UIMode: webui.Mode, WritesPerMinute: 100}
	if mut != nil {
		mut(&d)
	}
	ui, _ := webui.FS()
	srv := httptest.NewServer(httpserver.New(httpserver.Config{Version: "test", UIMode: webui.Mode, UI: ui, Auth: auth, API: api.New(d)}))
	t.Cleanup(srv.Close)
	o := jobstest.Fast
	o.ReconcileEvery = 500 * time.Millisecond
	w := e.Worker(o)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: authz}
	return &portal{e: e, m: m, url: srv.URL + "/api/v1", worker: w}
}

func (p *portal) body(edge string, seconds int) string {
	return fmt.Sprintf(`{"provider":"mock","edge_key":%q,"entitlement":{"kind":"repo","permission":"read"},"reason":"phase5","duration_seconds":%d}`, edge, seconds)
}

// FLOW-005: surrender is the immediate revoke path, long before expiry.
func TestSurrenderRevokesImmediately(t *testing.T) {
	p := newPortal(t, nil)
	jobstest.Start(t, p.worker)
	alice := login(t, p.e, p.m, "alice", authpolicy.Decision{Requester: true})
	bob := login(t, p.e, p.m, "approver", authpolicy.Decision{Approver: true, Groups: []string{"group:platform-approvers@example.com"}})
	req := alice.post(t, p.url+"/requests", p.body(p.e.ManageableEdge("surrender"), 3600))["request_id"].(string)
	gid := uuid.MustParse(bob.post(t, p.url+"/requests/"+req+"/approve", `{"version":1}`)["grant_id"].(string))
	p.e.WaitState(gid, domain.GrantActive, 20*time.Second)
	v := p.e.Count(`SELECT version FROM grants WHERE id = $1`, gid)
	alice.post(t, p.url+"/grants/"+gid.String()+"/surrender", fmt.Sprintf(`{"version":%d}`, v))
	p.e.WaitState(gid, domain.GrantRevoked, 20*time.Second)
	if r := p.e.Mock.Calls("Revoke"); r != 1 {
		t.Fatalf("Revoke=%d", r)
	}
	p.e.VerifyChain("grant", gid)
}

// FLOW-002: an unanswered request times out with audit and can no longer be approved.
func TestApprovalTimeoutExpiresRequest(t *testing.T) {
	p := newPortal(t, nil)
	alice := login(t, p.e, p.m, "alice", authpolicy.Decision{Requester: true})
	bob := login(t, p.e, p.m, "approver", authpolicy.Decision{Approver: true, Groups: []string{"group:platform-approvers@example.com"}})
	req := uuid.MustParse(alice.post(t, p.url+"/requests", p.body(p.e.ManageableEdge("timeout"), 600))["request_id"].(string))
	if _, err := p.e.Pool.Exec(context.Background(), `UPDATE requests SET approval_expires_at = now() - interval '1 minute' WHERE id = $1`, req); err != nil {
		t.Fatal(err)
	}
	if n, _, err := p.worker.ApprovalSweep(context.Background()); err != nil || n != 1 {
		t.Fatalf("sweep timed out %d, %v", n, err)
	}
	if s := p.e.Str(`SELECT status FROM requests WHERE id = $1`, req); s != "TIMED_OUT" {
		t.Fatalf("status %s", s)
	}
	if code, out := bob.do(t, http.MethodPost, p.url+"/requests/"+req.String()+"/approve", `{"version":2}`); code == http.StatusAccepted {
		t.Fatalf("approved a timed-out request: %v", out)
	}
	if n := p.e.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'request.timed_out'`, req); n != 1 {
		t.Fatal("timeout not audited")
	}
	p.e.VerifyChain("request", req)
}

// FLOW-004: emergency grants are capped by duration and per-day count; the
// allowed one still runs to verified REVOKED.
func TestEmergencyCapEnforced(t *testing.T) {
	p := newPortal(t, func(d *api.Deps) { d.EmergencyMaxPerDay = 1 })
	jobstest.Start(t, p.worker)
	admin := login(t, p.e, p.m, "admin", authpolicy.Decision{Admin: true, Groups: []string{"group:platform-admins@example.com"}})
	if code, out := admin.do(t, http.MethodPost, p.url+"/admin/emergency-grants", p.body(p.e.ManageableEdge("em-long"), 3601)); code != http.StatusForbidden {
		t.Fatalf("over 3600 s = %d %v", code, out)
	}
	gid := uuid.MustParse(admin.post(t, p.url+"/admin/emergency-grants", p.body(p.e.ManageableEdge("em-1"), 2))["grant_id"].(string))
	if code, out := admin.do(t, http.MethodPost, p.url+"/admin/emergency-grants", p.body(p.e.ManageableEdge("em-2"), 2)); code != http.StatusForbidden {
		t.Fatalf("second emergency in 24 h = %d %v", code, out)
	}
	p.e.WaitState(gid, domain.GrantActive, 20*time.Second)
	p.e.WaitState(gid, domain.GrantRevoked, 30*time.Second)
	if n := p.e.Count(`SELECT count(*) FROM audit_events WHERE action = 'emergency.create.denied'`); n != 2 {
		t.Fatalf("emergency denials audited = %d", n)
	}
	p.e.VerifyChain("grant", gid)
}
