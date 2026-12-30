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
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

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

// rc.6 admin recovery end to end: the real public handler (session.Manager,
// internal/api, the production policy bundle) and the real River worker.

type recoveryEnv struct {
	e                 *jobstest.Env
	m                 *session.Manager
	url               string
	w                 *jobs.Worker
	alice, bob, admin user
	aliceID, adminID  uuid.UUID
}

func newRecovery(t *testing.T) *recoveryEnv {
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
	ui, _ := webui.FS()
	srv := httptest.NewServer(httpserver.New(httpserver.Config{Version: "test", UIMode: webui.Mode, UI: ui, Auth: auth,
		API: api.New(api.Deps{Store: e.Store, Authz: authz, Jobs: ins, Sessions: m, UIMode: webui.Mode, WritesPerMinute: 100})}))
	t.Cleanup(srv.Close)
	w := e.Worker(jobstest.Fast)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: authz}
	r := &recoveryEnv{e: e, m: m, url: srv.URL, w: w}
	r.alice = login(t, e, m, "alice", authpolicy.Decision{Requester: true})
	r.bob = login(t, e, m, "approver", authpolicy.Decision{Approver: true, Groups: []string{"group:platform-approvers@example.com"}})
	r.admin = login(t, e, m, "admin", authpolicy.Decision{Admin: true, Requester: true})
	r.aliceID, r.adminID = e.User, e.Admin
	return r
}

// activeGrant takes a new request for alice through approval to a verified ACTIVE grant.
func (r *recoveryEnv) activeGrant(t *testing.T, name string) uuid.UUID {
	t.Helper()
	edge := r.e.ManageableEdge(name)
	created := r.alice.post(t, r.url+"/api/v1/requests", fmt.Sprintf(
		`{"provider":"mock","edge_key":%q,"entitlement":{"kind":"repo","permission":"read"},"reason":"recovery","duration_seconds":3600}`, edge))
	approved := r.bob.post(t, r.url+"/api/v1/requests/"+created["request_id"].(string)+"/approve", `{"version":1}`)
	gid := uuid.MustParse(approved["grant_id"].(string))
	r.e.WaitState(gid, domain.GrantActive, 20*time.Second)
	return gid
}

func startWorker(t *testing.T, w *jobs.Worker) *river.Client[pgx.Tx] {
	t.Helper()
	c, err := w.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopWorker(c) })
	return c
}

func stopWorker(c *river.Client[pgx.Tx]) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = c.Stop(ctx)
}

// A revoke job River discarded (the readback never cleared) is held; the
// admin retry queues one new job (a second retry is a no-op) and it finishes
// the revocation reading back first: the provider revoke ran exactly once.
func TestRetryDiscardedRevokeNoDoubleExecution(t *testing.T) {
	r := newRecovery(t)
	c := startWorker(t, r.w)
	gid := r.activeGrant(t, "retry")
	r.e.Mock.ReadbackLag(1000)
	r.e.Insert(jobs.RevokeArgs{GrantID: gid, Op: jobs.RevokeSurrender}, &river.InsertOpts{MaxAttempts: 2})
	jobstest.Eventually(t, 30*time.Second, "revoke job discarded", func() bool {
		return r.e.Count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant' AND state = 'discarded'`) == 1
	})
	stopWorker(c)
	if code, g := r.admin.do(t, http.MethodGet, r.url+"/api/v1/grants/"+gid.String(), ""); code != http.StatusOK || g["revoke_held"] != true {
		t.Fatalf("grant view %d %v, want revoke_held", code, g)
	}
	r.e.Mock.ReadbackLag(0) // the provider recovered
	if out := r.admin.post(t, r.url+"/api/v1/admin/grants/"+gid.String()+"/retry-revoke", `{"reason":"provider recovered"}`); out["outcome"] != "queued" {
		t.Fatalf("retry %v", out)
	}
	if out := r.admin.post(t, r.url+"/api/v1/admin/grants/"+gid.String()+"/retry-revoke", `{"reason":"clicked twice"}`); out["outcome"] != "already_queued" {
		t.Fatalf("second retry %v", out)
	}
	startWorker(t, r.w)
	r.e.WaitState(gid, domain.GrantRevoked, 30*time.Second)
	if n := r.e.Mock.Calls("Revoke"); n != 1 {
		t.Fatalf("provider Revoke ran %d times, want once", n)
	}
	if n := r.e.Count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant' AND args->>'op' = 'admin_retry'`); n != 1 {
		t.Fatalf("%d retry jobs, want 1", n)
	}
	r.e.VerifyChain("grant", gid)
}

// End-all: the identity is disabled, its live session is rejected on the
// next request (as is any new one), its pending request is cancelled and
// its ACTIVE grant is force revoked by the worker. Self end-all is refused;
// re-enable restores login.
func TestEndAllLifecycle(t *testing.T) {
	r := newRecovery(t)
	startWorker(t, r.w)
	gid := r.activeGrant(t, "endall")
	pending := r.alice.post(t, r.url+"/api/v1/requests", fmt.Sprintf(
		`{"provider":"mock","edge_key":%q,"entitlement":{"kind":"repo","permission":"read"},"reason":"second","duration_seconds":3600}`,
		r.e.ManageableEdge("pending")))
	path := r.url + "/api/v1/admin/identities/" + r.aliceID.String() + "/end-all"
	code, preview := r.admin.do(t, http.MethodGet, path, "")
	if code != http.StatusOK || preview["active_grants"] != 1.0 || preview["pending_requests"] != 1.0 || preview["live_sessions"] != 1.0 {
		t.Fatalf("preview %d %v", code, preview)
	}
	if code, _ := r.admin.do(t, http.MethodPost, r.url+"/api/v1/admin/identities/"+r.adminID.String()+"/end-all", `{"reason":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("self end-all = %d", code)
	}
	out := r.admin.post(t, path, `{"reason":"offboarded"}`)
	if counts, _ := out["counts"].(map[string]any); out["status"] != "disabled" || counts["sessions_revoked"] != 1.0 ||
		counts["requests_cancelled"] != 1.0 || counts["grants_force_revoked"] != 1.0 {
		t.Fatalf("end-all %v", out)
	}
	if code, _ := r.alice.do(t, http.MethodGet, r.url+"/api/v1/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("disabled identity's session = %d, want 401", code)
	}
	fresh := login(t, r.e, r.m, "alice", authpolicy.Decision{Requester: true})
	if code, _ := fresh.do(t, http.MethodGet, r.url+"/api/v1/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("new session of a disabled identity = %d, want 401", code)
	}
	r.e.WaitState(gid, domain.GrantRevoked, 30*time.Second)
	if n := r.e.Mock.Calls("Revoke"); n != 1 {
		t.Fatalf("Revoke %d", n)
	}
	if s := r.e.Str(`SELECT status FROM requests WHERE id = $1`, pending["request_id"]); s != "CANCELLED" {
		t.Fatalf("pending request %s", s)
	}
	r.e.VerifyChain("identity", r.aliceID)
	r.e.VerifyChain("grant", gid)

	r.admin.post(t, r.url+"/api/v1/admin/identities/"+r.aliceID.String()+"/enable", `{"reason":"rehired"}`)
	again := login(t, r.e, r.m, "alice", authpolicy.Decision{Requester: true})
	if code, _ := again.do(t, http.MethodGet, r.url+"/api/v1/me", ""); code != http.StatusOK {
		t.Fatalf("re-enabled identity's session = %d, want 200", code)
	}
}
