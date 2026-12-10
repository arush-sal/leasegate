//go:build integration

package lifecycle

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/providers/github/ghfake"
	"github.com/arush-sal/leasegate/internal/webui"
	"github.com/arush-sal/leasegate/policies"
)

// The Phase 4 parity test (exit gate PENDING-SANDBOX): GitHub requests go
// API -> approval -> real worker and production policy -> github adapter
// over ghfake via go-github (no GitHub call). Orgs are approved through the
// admin API after discovery found their installations. Covered: an outside
// collaborator invitation is INVITED (never ACTIVE) until accepted and
// verified, then ACTIVE -> expiry -> removed -> REVOKED; an unaccepted
// invitation is cancelled at its deadline; a temp team is created and
// deleted only when no external dependency remains; preexisting direct and
// team access is never claimed or removed; a non-member is blocked with no
// org invitation; a protected repo is refused.
func TestGitHubRequestApproveActiveExpireRevoked(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	f := ghfake.New(t)
	acme, acmeInst := f.AddOrg("acme")       // alice is a member
	partner, partInst := f.AddOrg("partner") // alice is an outside collaborator
	alice := f.AddUser("alice", acme)
	carol := f.AddUser("carol", acme)
	api1 := f.AddRepo(acme, "api", nil, nil)
	lib := f.AddRepo(acme, "lib", nil, nil)
	web := f.AddRepo(acme, "web", nil, nil)
	infra := f.AddRepo(acme, "infra", nil, map[string]string{jobstest.ProtectKey: jobstest.ProtectValue})
	sdk := f.AddRepo(partner, "sdk", nil, nil)
	docs := f.AddRepo(partner, "docs", nil, nil)
	devs := f.AddTeam(acme, "devs", 0)
	f.Mutate(func(s *ghfake.State) {
		s.Repos[lib].Collabs[alice] = "read" // preexisting direct access, not ours
		s.Teams[devs].Members[alice] = "member"
		s.Teams[devs].Repos[web] = "write" // preexisting team access, not ours
	})

	engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	authz := &policy.Authorizer{Engine: engine, Guard: e.Guard()}
	o := jobstest.Fast
	o.ReconcileEvery = 500 * time.Millisecond
	w := e.Worker(o)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: authz}
	e.GitHubProvider(w, f)
	e.Rediscover(w) // installations become pending scopes, never approved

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
	adm := login(t, e, m, "admin", authpolicy.Decision{Admin: true})

	cfg := `{"allowed_permissions":["read","triage","write"],"allow_outside_collaborators":true,"allow_temp_teams":true}`
	for org, inst := range map[int64]int64{acme: acmeInst, partner: partInst} {
		adm.post(t, srv.URL+"/api/v1/admin/scopes", `{"provider":"github","scope_key":"`+github.OrgKey(org)+`","installation_id":"`+
			strconv.FormatInt(inst, 10)+`","github":`+cfg+`,"protect_tag_key":"`+jobstest.ProtectKey+`","protect_tag_value":"`+
			jobstest.ProtectValue+`","reason":"reviewed"}`)
	}
	e.Rediscover(w)
	e.SelectAll("github")
	e.MapGitHub(alice, "alice")
	jobstest.Start(t, w)

	body := func(edge github.Edge, kind, perm string, repos []string, secs int) string {
		ent := map[string]any{"kind": kind, "permission": perm}
		if repos != nil {
			ent["github"] = map[string]any{"repos": repos}
		}
		b, _ := json.Marshal(map[string]any{"provider": "github", "edge_key": edge.Key(), "entitlement": ent, "reason": "e2e",
			"duration_seconds": secs})
		return string(b)
	}
	collab := func(org, repo int64, perm string, secs int) string {
		return body(github.Edge{Kind: github.EdgeCollaborator, Org: org, Repo: repo, User: alice}, github.KindCollaborator, perm, nil, secs)
	}
	temp := func(org, repo int64, perm string, secs int) string {
		return body(github.Edge{Kind: github.EdgeTempTeamMember, Org: org, Repo: repo, Permission: perm, User: alice},
			github.KindTempTeamMember, perm, nil, secs)
	}
	approve := func(b string) uuid.UUID {
		t.Helper()
		id := req.post(t, srv.URL+"/api/v1/requests", b)["request_id"].(string)
		a := appr.post(t, srv.URL+"/api/v1/requests/"+id+"/approve", `{"version":1}`)
		return uuid.MustParse(a["grant_id"].(string))
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		jobstest.Eventually(t, 20*time.Second, what, ok)
	}

	// Invitation: INVITED and never ACTIVE while pending. Accepted, nothing
	// attributes the collaborator to our invitation (Codex P4 H5): held
	// AMBIGUOUS_OWNERSHIP for review, never ACTIVE, nothing removed.
	g := approve(collab(partner, sdk, "read", 3))
	e.WaitState(g, domain.GrantInvited, 20*time.Second)
	eventually("no invitation at GitHub", func() bool { return len(f.Snapshot().Repos[sdk].Invitations) == 1 })
	time.Sleep(time.Second) // several worker polls while pending
	if s, _ := e.State(g); s != string(domain.GrantInvited) ||
		e.Count(`SELECT count(*) FROM grants WHERE id = $1 AND activated_at IS NULL`, g) != 1 {
		t.Fatalf("pending invitation grant %s or clock started", s)
	}
	if !f.Accept(sdk, alice) {
		t.Fatal("no invitation to accept")
	}
	eventually("accepted invitation not held for review", func() bool {
		s, r := e.State(g)
		return s == string(domain.GrantInvited) && r == string(domain.ReasonAmbiguousOwnership)
	})
	if e.Count(`SELECT count(*) FROM grants WHERE id = $1 AND activated_at IS NULL`, g) != 1 || f.Snapshot().Repos[sdk].Collabs[alice] != "read" {
		t.Fatal("unattributed acceptance activated or collaborator removed")
	}
	e.VerifyChain("grant", g)

	// An unaccepted invitation is cancelled and verified gone at its deadline.
	g = approve(collab(partner, docs, "read", 3600))
	e.WaitState(g, domain.GrantInvited, 20*time.Second)
	if _, err := e.Pool.Exec(ctx, `UPDATE invites SET deadline = now() - interval '1 minute' WHERE grant_id = $1`, g); err != nil {
		t.Fatal(err)
	}
	e.WaitState(g, domain.GrantRevoked, 30*time.Second)
	if r := f.Snapshot().Repos[docs]; len(r.Invitations) != 0 || r.Collabs[alice] != "" {
		t.Fatalf("left at GitHub: %+v", r)
	}
	if e.Count(`SELECT count(*) FROM grants WHERE id = $1 AND activated_at IS NULL`, g) != 1 {
		t.Fatal("expired invitation grant was activated")
	}

	// Temp team: created with membership and repo permission, deleted after
	// expiry with no dependencies left.
	slug := github.TempTeamSlug(api1, "write")
	tempTeam := func() *ghfake.Team {
		for _, tm := range f.Snapshot().Teams {
			if tm.Slug == slug {
				return tm
			}
		}
		return nil
	}
	g = approve(temp(acme, api1, "write", 3))
	e.WaitState(g, domain.GrantActive, 20*time.Second)
	if tm := tempTeam(); tm == nil || tm.Members[alice] != "member" || tm.Repos[api1] != "write" {
		t.Fatalf("temp team after ACTIVE: %+v", tm)
	}
	e.WaitState(g, domain.GrantRevoked, 30*time.Second)
	eventually("temp team not deleted with dependencies clear", func() bool { return tempTeam() == nil })

	// An external member is a dependency: the team is kept, only alice leaves.
	g = approve(temp(acme, api1, "write", 3))
	e.WaitState(g, domain.GrantActive, 20*time.Second)
	f.Mutate(func(s *ghfake.State) {
		for _, tm := range s.Teams {
			if tm.Slug == slug {
				tm.Members[carol] = "member"
			}
		}
	})
	e.WaitState(g, domain.GrantRevoked, 30*time.Second)
	if tm := tempTeam(); tm == nil || tm.Members[carol] != "member" || tm.Members[alice] != "" {
		t.Fatalf("temp team with an external member: %+v", tm)
	}

	// Preexisting direct and team access: never claimed, upgraded or removed.
	writes := f.WritesCount()
	for _, b := range []string{
		collab(acme, lib, "write", 60),
		body(github.Edge{Kind: github.EdgeTeamMember, Org: acme, Team: devs, User: alice}, github.KindTeamMember, github.PermMember,
			[]string{github.RepoKey(acme, web)}, 60),
	} {
		e.WaitState(approve(b), domain.GrantBlocked, 20*time.Second)
	}
	s := f.Snapshot()
	if s.Repos[lib].Collabs[alice] != "read" || s.Teams[devs].Members[alice] != "member" || s.Teams[devs].Repos[web] != "write" {
		t.Fatalf("preexisting access changed: lib %+v devs %+v", s.Repos[lib].Collabs, s.Teams[devs])
	}
	if f.WritesCount() != writes {
		t.Fatalf("%d GitHub writes for preexisting access", f.WritesCount()-writes)
	}
	if n := e.Count(`SELECT count(*) FROM grants WHERE state = 'BLOCKED' AND reason_code = $1`, string(domain.ReasonAlreadyHasAccess)); n != 2 {
		t.Fatalf("%d ALREADY_HAS_ACCESS grants", n)
	}

	// Refused at the API with no provider write and no org invitation.
	for name, c := range map[string]struct{ body, code string }{
		"non-member temp team": {temp(partner, sdk, "read", 60), string(domain.ErrCodeExternalPrerequisite)},
		"protected repo":       {collab(acme, infra, "read", 60), "PROTECTED_TERRAFORM"},
	} {
		if status, out := req.do(t, http.MethodPost, srv.URL+"/api/v1/requests", c.body); status < 400 || out["code"] != c.code {
			t.Errorf("%s: %d %v, want %s", name, status, out, c.code)
		}
	}
	if s := f.Snapshot(); s.OrgInvitesSent != 0 || len(s.Unexpected) != 0 || f.WritesCount() != writes {
		t.Fatalf("org invitations %d, unexpected routes %v, writes %d", s.OrgInvitesSent, s.Unexpected, f.WritesCount()-writes)
	}
}
