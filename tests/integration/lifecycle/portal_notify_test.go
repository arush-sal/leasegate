//go:build integration

package lifecycle

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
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
	"github.com/arush-sal/leasegate/internal/notify"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

type recordingSink struct {
	mu  sync.Mutex
	got []notify.Notification
}

func (*recordingSink) Channel() string { return "email" }

func (r *recordingSink) Deliver(_ context.Context, n notify.Notification) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, n)
	return nil
}

func (r *recordingSink) to(email string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, n := range r.got {
		if n.Recipient.Email == email {
			out = append(out, n.Topic+":"+n.Status)
		}
	}
	return out
}

// TestPortalLifecycleNotifies (CORE-004, done-when): a portal request runs
// to verified REVOKED and the outbox emails the approver about the new
// request and the requester about the decision and every grant state, each
// with only the portal link.
func TestPortalLifecycleNotifies(t *testing.T) {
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
	srv := httptest.NewServer(httpserver.New(httpserver.Config{Version: "test", UIMode: "headless",
		API: api.New(api.Deps{Store: e.Store, Authz: authz, Jobs: ins, Sessions: m, WritesPerMinute: 100})}))
	t.Cleanup(srv.Close)
	alice := login(t, e, m, "alice", authpolicy.Decision{Requester: true})
	bob := login(t, e, m, "approver", authpolicy.Decision{Approver: true, Groups: []string{"group:platform-approvers@example.com"}})

	o := jobstest.Fast
	o.ReconcileEvery = 500 * time.Millisecond // drives expiry
	w := e.Worker(o)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: authz}
	jobstest.Start(t, w)
	sink := &recordingSink{}
	d := &jobs.Dispatcher{Store: e.Store, Sinks: []notify.Sink{sink}, PublicURL: "https://leasegate.example.com"}

	edge := e.ManageableEdge("notify")
	created := alice.post(t, srv.URL+"/api/v1/requests", fmt.Sprintf(
		`{"provider":"mock","edge_key":%q,"entitlement":{"kind":"repo","permission":"read"},"reason":"incident 42","duration_seconds":2}`, edge))
	reqID := uuid.MustParse(created["request_id"].(string))
	if _, err := d.DispatchOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := sink.to("approver@example.com"); !slices.Equal(got, []string{"request.created:PENDING_APPROVAL"}) {
		t.Fatalf("approver emails = %v", got)
	}
	approved := bob.post(t, srv.URL+"/api/v1/requests/"+reqID.String()+"/approve", `{"version":1}`)
	gid := uuid.MustParse(approved["grant_id"].(string))
	e.WaitState(gid, domain.GrantActive, 20*time.Second)
	e.WaitState(gid, domain.GrantRevoked, 30*time.Second)
	for {
		n, err := d.DispatchOnce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	got := sink.to("alice@example.com")
	for _, want := range []string{"request.created:PENDING_APPROVAL", "request.decided:APPROVED", "grant.state_changed:ACTIVE",
		"grant.state_changed:REVOKED"} {
		if !slices.Contains(got, want) {
			t.Errorf("requester emails %v lack %s", got, want)
		}
	}
	for _, n := range sink.got {
		if n.Link != "https://leasegate.example.com/requests/"+reqID.String() {
			t.Fatalf("link %q", n.Link)
		}
	}
	if n := e.Count(`SELECT count(*) FROM notification_deliveries WHERE channel = 'email' AND state <> 'DELIVERED'`); n != 0 {
		t.Fatalf("%d undelivered email rows", n)
	}
}
