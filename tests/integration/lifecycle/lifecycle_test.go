//go:build integration

// Package lifecycle is the API + worker parity test: request -> approve ->
// ACTIVE -> expire -> REVOKED through the real public handler (httpserver +
// internal/api + session.Manager) and the real River worker with the
// production provision authorizer, audit chains verified. It runs under both
// the default and embedded_ui build tags (make test-integration).
package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/audit"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/webui"
	"github.com/arush-sal/leasegate/policies"
)

// user is one logged-in principal: its session cookie and CSRF token.
type user struct{ cookie, csrf string }

func login(t *testing.T, e *jobstest.Env, m *session.Manager, name string, d authpolicy.Decision) user {
	t.Helper()
	id, err := e.Q.UpsertIdentity(context.Background(), db.UpsertIdentityParams{Issuer: "https://dex.test", Subject: name,
		ConnectorID: "google", Email: name + "@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	d.Allowed, d.VerifiedAt = true, time.Now() // as if the directory answered just now
	c, csrf, err := m.Issue(context.Background(), e.Q, id.ID, d)
	if err != nil {
		t.Fatal(err)
	}
	return user{c, csrf}
}

func (u user) do(t *testing.T, method, url, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: session.CookieName(false), Value: u.cookie}) //nolint:gosec // G124: request-side cookie in a test
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", u.csrf)
		req.Header.Set("Idempotency-Key", uuid.NewString())
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // test client, local URL
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (u user) post(t *testing.T, url, body string) map[string]any {
	t.Helper()
	code, out := u.do(t, http.MethodPost, url, body)
	if code != http.StatusAccepted {
		t.Fatalf("POST %s: %d %v", url, code, out)
	}
	return out
}

func TestRequestApproveActiveExpireRevoked(t *testing.T) {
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

	alice := login(t, e, m, "alice", authpolicy.Decision{Requester: true})
	bob := login(t, e, m, "approver", authpolicy.Decision{Approver: true, Groups: []string{"group:platform-approvers@example.com"}})

	if code, _ := (user{}).do(t, http.MethodGet, srv.URL+"/api/v1/version", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated version = %d", code)
	}
	if code, v := alice.do(t, http.MethodGet, srv.URL+"/api/v1/version", ""); code != http.StatusOK || v["ui"] != webui.Mode {
		t.Fatalf("version = %d %v, want ui %q", code, v, webui.Mode)
	}

	o := jobstest.Fast
	o.ReconcileEvery = 500 * time.Millisecond
	w := e.Worker(o)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: authz}
	jobstest.Start(t, w)

	edge := e.ManageableEdge("lifecycle")
	created := alice.post(t, srv.URL+"/api/v1/requests", fmt.Sprintf(
		`{"provider":"mock","edge_key":%q,"entitlement":{"kind":"repo","permission":"read"},"reason":"lifecycle","duration_seconds":2}`, edge))
	reqID := uuid.MustParse(created["request_id"].(string))
	approved := bob.post(t, srv.URL+"/api/v1/requests/"+reqID.String()+"/approve", `{"version":1}`)
	gid := uuid.MustParse(approved["grant_id"].(string))
	e.WaitState(gid, domain.GrantActive, 20*time.Second)
	e.WaitState(gid, domain.GrantRevoked, 30*time.Second)
	if a, r := e.Mock.Calls("Apply"), e.Mock.Calls("Revoke"); a != 1 || r != 1 {
		t.Fatalf("Apply=%d Revoke=%d", a, r)
	}
	e.VerifyChain("request", reqID)
	e.VerifyChain("grant", gid)
	if n := e.Count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = $1 AND allow AND bundle_sha256 = $2`,
		jobs.EntrypointProvision, engine.Digest()); n != 1 {
		t.Fatalf("%d provision decisions from the real bundle", n)
	}

	d := &jobs.Dispatcher{Store: e.Store}
	for {
		n, err := d.DispatchOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE state <> 'DELIVERED'`); n != 0 {
		t.Fatalf("%d undelivered outbox rows", n)
	}
	if n := e.Count(`SELECT count(*) FROM notification_deliveries WHERE recipient_id = $1 AND template = $2`, e.User, audit.TopicGrantStateChanged); n < 8 {
		t.Fatalf("%d portal notifications for grant transitions", n)
	}
}
