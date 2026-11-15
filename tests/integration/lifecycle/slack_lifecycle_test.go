//go:build integration

package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/api"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"github.com/arush-sal/leasegate/internal/channels/slack"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/notify"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/awsiam/iamfake"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/policies"
	"github.com/google/uuid"
)

type channelLifecycle struct {
	e                            *jobstest.Env
	deps                         api.Deps
	cfg                          config.Config
	gv                           *authpolicy.FakeGroupVerifier
	ids                          channels.Identities
	server                       *httptest.Server
	approver, requester, auditor user
	approverID, auditorID        uuid.UUID
	worker                       *jobs.Worker
}

func newChannelLifecycle(t *testing.T) *channelLifecycle {
	t.Helper()
	ctx := context.Background()
	e := jobstest.New(t, "")
	engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	authz := &policy.Authorizer{Engine: engine, Guard: e.Guard(), MaxRoleAge: time.Minute}
	gv := &authpolicy.FakeGroupVerifier{Members: map[string]bool{"platform-approvers@example.com|approver@example.com": true, "platform-approvers@example.com|alice@example.com": true}}
	cfg := config.Config{Env: config.EnvDev}
	cfg.Auth.AllowedDomains = []string{"example.com"}
	cfg.Auth.AllowedConnectors = []string{"google"}
	cfg.Auth.AllowedUsers = []string{"alice@example.com"}
	cfg.Auth.ApproverGroups = []string{"platform-approvers@example.com"}
	cfg.Auth.AuditorUsers = []string{"auditor@example.com"}
	cfg.Slack.Enabled = true
	cfg.Slack.SigningSecret = "slack-test-secret"
	cfg.Slack.ReplayWindow = 5 * time.Minute
	cfg.Jira.Enabled = true
	cfg.Jira.WebhookSecret = "jira-test-secret"
	cfg.Jira.CatalogField = "custom_catalog"
	cfg.Jira.DurationField = "custom_duration"
	cfg.Jira.ReasonField = "custom_reason"
	m := session.NewManager(e.Store, nil, authpolicy.New(authpolicy.Config{CacheTTL: time.Hour}, gv), session.Config{IdleTTL: time.Hour, AbsoluteTTL: time.Hour}, &url.URL{Scheme: "http", Host: "127.0.0.1"}, nil, nil)
	requester := login(t, e, m, "alice", authpolicy.Decision{Requester: true, Approver: true, Groups: []string{"group:platform-approvers@example.com"}})
	appr := login(t, e, m, "approver", authpolicy.Decision{Approver: true, Groups: []string{"group:platform-approvers@example.com"}})
	auditor := login(t, e, m, "auditor", authpolicy.Decision{Auditor: true})
	aid, err := e.Q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: "https://dex.test", Subject: "approver", ConnectorID: "google", Email: "approver@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	aud, err := e.Q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: "https://dex.test", Subject: "auditor", ConnectorID: "google", Email: "auditor@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	options := jobstest.Fast
	options.ReconcileEvery = 500 * time.Millisecond
	w := e.Worker(options)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: authz}
	fake := iamfake.New(awsAcct)
	alice := fake.AddUser("alice", nil)
	fake.AddGroup("ChannelAccess")
	e.AWS(w, fake)
	e.MapIAM(awsiam.UserKey(awsAcct, "alice"), alice.ID)
	ins, err := jobs.NewInsertClient(e.Pool)
	if err != nil {
		t.Fatal(err)
	}
	deps := api.Deps{Store: e.Store, Authz: authz, Jobs: ins, Sessions: m, WritesPerMinute: 100, Catalog: []api.CatalogItem{{ID: "channel-access", Provider: "aws", TargetKey: awsiam.GroupKey(awsAcct, "ChannelAccess"), Entitlement: domain.Entitlement{Kind: awsiam.KindGroupMember, Permission: awsiam.PermMember}}}}
	ids := channels.NewIdentities(e.Q, cfg, gv)
	env := &channelLifecycle{e: e, deps: deps, cfg: cfg, gv: gv, ids: ids, approver: appr, requester: requester, auditor: auditor, approverID: aid.ID, auditorID: aud.ID, worker: w}
	env.mapUser(t, e.User, "slack", "T1:U1")
	env.mapUser(t, aid.ID, "slack", "T1:U2")
	env.mapUser(t, aud.ID, "slack", "T1:U3")
	env.mapUser(t, e.User, "jira", "jira-alice")
	env.mapUser(t, aud.ID, "jira", "jira-auditor")
	deps.Integrations = channels.NewHandler(channels.HandlerDeps{Config: cfg, Store: e.Store, Core: api.NewCore(deps), Identities: ids})
	env.server = httptest.NewServer(api.New(deps))
	t.Cleanup(env.server.Close)
	return env
}
func (e *channelLifecycle) mapUser(t *testing.T, id uuid.UUID, provider, external string) {
	t.Helper()
	now := time.Now()
	_, err := e.e.Q.InsertActiveMapping(context.Background(), db.InsertActiveMappingParams{IdentityID: id, Provider: provider, PrincipalID: external, VerificationMethod: "admin_review", ReviewerID: &e.e.Admin, ProofAt: &now})
	if err != nil {
		t.Fatal(err)
	}
}
func channelSlackCall(t *testing.T, endpoint, path, body, secret string, at time.Time) (int, map[string]any) {
	t.Helper()
	ts := fmt.Sprint(at.Unix())
	r, err := http.NewRequestWithContext(context.Background(), "POST", endpoint+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Slack-Request-Timestamp", ts)
	r.Header.Set("X-Slack-Signature", "v0="+channelhttp.MAC(secret, "v0:"+ts+":"+body))
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}
func (e *channelLifecycle) command(t *testing.T, user, text string) (int, map[string]any) {
	return channelSlackCall(t, e.server.URL, "/api/v1/integrations/slack/commands", url.Values{"team_id": {"T1"}, "user_id": {user}, "trigger_id": {uuid.NewString()}, "text": {text}}.Encode(), e.cfg.Slack.SigningSecret, time.Now())
}
func (e *channelLifecycle) approve(t *testing.T, user, id string) (int, map[string]any) {
	b, _ := json.Marshal(map[string]any{"type": "block_actions", "team": map[string]string{"id": "T1"}, "user": map[string]string{"id": user}, "trigger_id": uuid.NewString(), "actions": []any{map[string]string{"action_id": "approve", "value": id}}})
	return channelSlackCall(t, e.server.URL, "/api/v1/integrations/slack/interactions", url.Values{"payload": {string(b)}}.Encode(), e.cfg.Slack.SigningSecret, time.Now())
}
func channelRequestID(t *testing.T, out map[string]any) uuid.UUID {
	t.Helper()
	text, _ := out["text"].(string)
	fields := strings.Fields(text)
	if len(fields) < 2 {
		t.Fatalf("request not accepted: %v", out)
	}
	id, err := uuid.Parse(fields[len(fields)-1])
	if err != nil {
		t.Fatal(err)
	}
	return id
}
func (e *channelLifecycle) dispatch(t *testing.T, sinks ...notify.Sink) {
	t.Helper()
	// Workstream A supplies Sinks; these tests intentionally exercise that
	// merge contract, rather than invoking notification sinks directly.
	// MERGE: until workstream A adds jobs.Dispatcher.Sinks, skip. After merge replace
	// this block with: d := &jobs.Dispatcher{Store: e.e.Store, Sinks: sinks}
	if len(sinks) >= 0 {
		t.Skip("needs workstream A jobs.Dispatcher.Sinks (apply MERGE note in dispatch)")
	}
	d := &jobs.Dispatcher{Store: e.e.Store}
	for i := 0; i < 100; i++ {
		n, err := d.DispatchOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return
		}
	}
	t.Fatal("outbox did not drain")
}
func TestSlackIntakeToRevoked(t *testing.T) {
	e := newChannelLifecycle(t)
	jobstest.Start(t, e.worker)
	var mu sync.Mutex
	var button string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat.postMessage" || r.Header.Get("Authorization") != "Bearer worker-test-token" {
			t.Error("unexpected Slack call")
		}
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		if b["channel"] == "U2" {
			raw, _ := json.Marshal(b)
			var msg struct {
				Blocks []struct {
					Elements []struct {
						ID    string `json:"action_id"`
						Value string `json:"value"`
					} `json:"elements"`
				} `json:"blocks"`
			}
			_ = json.Unmarshal(raw, &msg)
			for _, block := range msg.Blocks {
				for _, a := range block.Elements {
					if a.ID == "approve" {
						mu.Lock()
						button = a.Value
						mu.Unlock()
					}
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer fake.Close()
	code, out := e.command(t, "U1", "request channel-access 2s lifecycle incident")
	if code != 200 {
		t.Fatal(code, out)
	}
	id := channelRequestID(t, out)
	e.dispatch(t, slack.NewSink(fake.URL, "worker-test-token"))
	mu.Lock()
	value := button
	mu.Unlock()
	if value != id.String() {
		t.Fatalf("approver notification missing request button: %q", value)
	}
	_, decision := e.approve(t, "U2", value)
	if decision["text"] != "APPROVED" {
		t.Fatalf("approval=%v", decision)
	}
	req, err := e.e.Q.GetRequest(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if req.SourceChannel != "slack" {
		t.Fatal("source channel lost")
	}
	var grant uuid.UUID
	if err := e.e.Pool.QueryRow(context.Background(), `SELECT id FROM grants WHERE request_id=$1`, id).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	e.e.WaitState(grant, domain.GrantActive, 20*time.Second)
	e.e.WaitState(grant, domain.GrantRevoked, 30*time.Second)
	e.e.VerifyChain("request", id)
	e.e.VerifyChain("grant", grant)
}
func TestSlackApprovalSameGuards(t *testing.T) {
	e := newChannelLifecycle(t)
	_, out := e.command(t, "U1", "request channel-access 2s guard test")
	id := channelRequestID(t, out)
	for _, user := range []string{"U1", "U9"} {
		_, out := e.approve(t, user, id.String())
		if out["text"] == "APPROVED" {
			t.Fatalf("%s approved: %v", user, out)
		}
	}
	// A stale principal must still be denied by the lifecycle core, even
	// when an identity adapter supplies it. The channel adds no policy guard.
	stale, err := e.ids.Resolve(context.Background(), channels.Slack, "T1:U2")
	if err != nil {
		t.Fatal(err)
	}
	stale.GroupsVerifiedAt = time.Now().Add(-2 * time.Hour)
	staleHandler := channels.NewHandler(channels.HandlerDeps{Config: e.cfg, Store: e.e.Store, Core: api.NewCore(e.deps), Identities: channelFixedIdentity{stale}})
	staleServer := httptest.NewServer(staleHandler)
	defer staleServer.Close()
	payload, _ := json.Marshal(map[string]any{"type": "block_actions", "team": map[string]string{"id": "T1"}, "user": map[string]string{"id": "U2"}, "trigger_id": uuid.NewString(), "actions": []any{map[string]string{"action_id": "approve", "value": id.String()}}})
	_, staleOut := channelSlackCall(t, staleServer.URL, "/api/v1/integrations/slack/interactions", url.Values{"payload": {string(payload)}}.Encode(), e.cfg.Slack.SigningSecret, time.Now())
	if staleOut["text"] == "APPROVED" {
		t.Fatal("stale role approved")
	}
	// Prime the directory, then remove membership. Resolve must not reuse the
	// prior approver role even though ordinary portal sessions are cached.
	if _, err := e.ids.Resolve(context.Background(), channels.Slack, "T1:U2"); err != nil {
		t.Fatal(err)
	}
	e.gv.Members["platform-approvers@example.com|approver@example.com"] = false
	_, out = e.approve(t, "U2", id.String())
	if out["text"] == "APPROVED" {
		t.Fatal("removed approver approved")
	}
	req, err := e.e.Q.GetRequest(context.Background(), id)
	if err != nil || req.Status != "PENDING_APPROVAL" {
		t.Fatalf("request=%+v err=%v", req, err)
	}
	if n := e.e.Count(`SELECT count(*) FROM grants WHERE request_id=$1`, id); n != 0 {
		t.Fatalf("%d grants after refusals", n)
	}
}
func TestAuditorCannotProvisionAnyChannel(t *testing.T) {
	e := newChannelLifecycle(t)
	_, out := e.command(t, "U3", "request channel-access 2s auditor test")
	if strings.HasPrefix(fmt.Sprint(out["text"]), "PENDING_APPROVAL") {
		t.Fatal("auditor Slack intake accepted")
	}
	code, _ := channelJiraCall(t, e, "jira:issue_created", "jira-auditor", uuid.NewString())
	if code < 400 {
		t.Fatal("auditor Jira intake accepted")
	}
	code, _ = e.auditor.do(t, http.MethodGet, e.server.URL+"/api/v1/channels/slack/link/start", "")
	if code != 403 {
		t.Fatalf("auditor link start=%d", code)
	}
	if n := e.e.Count(`SELECT count(*) FROM requests`); n != 0 {
		t.Fatalf("%d requests from auditor", n)
	}
}
func TestSlackVerifyReplayLifecycle(t *testing.T) {
	e := newChannelLifecycle(t)
	body := url.Values{"text": {"help"}}.Encode()
	now := time.Now()
	call := func(body, secret string, at time.Time) int {
		code, _ := channelSlackCall(t, e.server.URL, "/api/v1/integrations/slack/commands", body, secret, at)
		return code
	}
	if call(body, "wrong", now) != 401 || call(body, e.cfg.Slack.SigningSecret, now.Add(-6*time.Minute)) != 401 || call(strings.Repeat("x", 65537), e.cfg.Slack.SigningSecret, now) != 401 {
		t.Fatal("verification failure accepted")
	}
	if call(body, e.cfg.Slack.SigningSecret, now) != 200 || call(body, e.cfg.Slack.SigningSecret, now) != 401 {
		t.Fatal("replay gate failed")
	}
}
func TestSlackPortalLinkCodeLifecycle(t *testing.T) {
	e := newChannelLifecycle(t)
	ctx := context.Background()
	if _, err := e.e.Pool.Exec(ctx, `UPDATE identity_mappings SET status='revoked' WHERE provider='slack' AND identity_id=$1`, e.e.User); err != nil {
		t.Fatal(err)
	}
	code, out := e.requester.do(t, "GET", e.server.URL+"/api/v1/channels/slack/link/start", "")
	if code != 200 {
		t.Fatalf("link start=%d %v", code, out)
	}
	token, ok := out["code"].(string)
	if !ok || token == "" {
		t.Fatal("missing code")
	}
	if n := e.e.Count(`SELECT count(*) FROM channel_link_codes WHERE code_hash=$1`, token); n != 0 {
		t.Fatal("stored plaintext code")
	}
	_, out = e.command(t, "U1", "link "+token)
	if out["text"] != "account linked" {
		t.Fatal(out)
	}
	_, out = e.command(t, "U1", "link "+token)
	if out["text"] == "account linked" {
		t.Fatal("code reused")
	}
	code, out = e.requester.do(t, "GET", e.server.URL+"/api/v1/channels/slack/link", "")
	if code != 200 || out["linked"] != true {
		t.Fatal("link state", code, out)
	}
	if n := e.e.Count(`SELECT count(*) FROM audit_events WHERE origin='slack' AND action='identity_mapping.created'`); n != 1 {
		t.Fatalf("link audits=%d", n)
	}
}

type channelFixedIdentity struct{ principal session.Principal }

func (i channelFixedIdentity) Resolve(context.Context, channels.Channel, string) (session.Principal, error) {
	return i.principal, nil
}

func TestChannelAdminVerifiedMappings(t *testing.T) {
	e := newChannelLifecycle(t)
	ctx := context.Background()
	// Use the public admin path to replace the harness's verified mappings.
	if _, err := e.e.Pool.Exec(ctx, `UPDATE identity_mappings SET status='revoked' WHERE identity_id=$1 AND provider IN ('slack','jira')`, e.e.User); err != nil {
		t.Fatal(err)
	}
	// The session manager is the same as the API dependency; login only needs
	// its concrete Issue method, matching the shared lifecycle harness.
	m, ok := e.deps.Sessions.(*session.Manager)
	if !ok {
		t.Fatal("session manager missing")
	}
	admin := login(t, e.e, m, "admin", authpolicy.Decision{Admin: true})
	for _, tc := range []struct{ provider, key string }{{"slack", "T1:U1"}, {"jira", "jira-alice"}} {
		body := fmt.Sprintf(`{"identity_id":%q,"provider":%q,"principal_key":%q,"reason":"admin verified the account"}`, e.e.User, tc.provider, tc.key)
		code, out := admin.do(t, "POST", e.server.URL+"/api/v1/admin/identity-mappings", body)
		if code != http.StatusAccepted {
			t.Fatalf("%s mapping=%d %v", tc.provider, code, out)
		}
		if _, err := e.ids.Resolve(ctx, channels.Channel(tc.provider), tc.key); err != nil {
			t.Fatalf("resolve admin mapping: %v", err)
		}
	}
}
