//go:build integration

package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/auth/githublink"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

const ghOrg = "github/1234"
const ghRepo = ghOrg + "/repo/5678"
const ghOther = ghOrg + "/repo/9999"
const ghTeam = ghOrg + "/team/9"
const ghConfig = `{"allowed_permissions":["read","write"],"allow_outside_collaborators":false,"allow_temp_teams":true}`

func githubEnv(t *testing.T, opts ...envOpt) *env {
	t.Helper()
	opts = append(opts, func(d *api.Deps) {
		d.EnabledProviders = []string{"github"}
		g, err := guard.New(guard.DerivedParents{Store: postgres.NewGuardStore(db.New(d.Store.Pool)), Derive: github.DeriveParents}, 24*time.Hour, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		d.Authz.(*policy.Authorizer).Guard = g
	})
	e := newEnv(t, opts...)
	e.exec(`INSERT INTO approved_provider_scopes(provider,scope_key,external_id,status)VALUES('github',$1,'77','pending')`, ghOrg)
	for key, meta := range map[string]map[string]string{
		ghOrg:  {github.MetaMemberIDs: `[42]`},
		ghRepo: {github.MetaPendingInvitees: `[]`}, ghOther: {},
		ghTeam: {github.MetaIDPSynced: "false", github.MetaTeamSlug: "devs", github.MetaComputedRepos: `[{"repo_id":5678,"permission":"read"},{"repo_id":9999,"permission":"write"}]`},
	} {
		var id uuid.UUID
		if err := e.pool.QueryRow(context.Background(), `INSERT INTO resources(provider,key,kind,metadata)VALUES('github',$1,'resource',$2)RETURNING id`, key, mustJSON(meta)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		e.exec(`INSERT INTO protected_resources(resource_id,key,source,tag_protected,observed_at,admin_selection,selected_by,selection_reason,selected_at,evidence_digest)VALUES($1,$2,'ADMIN_SELECTION',false,now(),'MANAGEABLE',$3,'seed',now(),$4)`, id, key, e.ids["admin"].IdentityID, fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key))))
	}
	return e
}
func (e *env) approveGithub() {
	e.t.Helper()
	r := e.as("admin").post("/api/v1/admin/scopes", `{"provider":"github","scope_key":"`+ghOrg+`","installation_id":"77","github":`+ghConfig+`,"protect_tag_key":"topic:terraform","protect_tag_value":"true","reason":"reviewed"}`)
	if r.Code != 202 {
		e.t.Fatalf("approve org=%d %s", r.Code, r.Body)
	}
	e.exec(`INSERT INTO identity_mappings(identity_id,provider,provider_principal_id,provider_principal_name,verification_method,proof_at,status)VALUES($1,'github','42','octocat','github_oauth',now(),'active')`, e.ids["requester"].IdentityID)
}
func ghBody(key, kind, perm string, repos []string) string {
	ent := map[string]any{"kind": kind, "permission": perm}
	if repos != nil {
		ent["github"] = map[string]any{"repos": repos}
	}
	b, _ := json.Marshal(map[string]any{"provider": "github", "edge_key": key, "entitlement": ent, "reason": "debug", "duration_seconds": 3600})
	return string(b)
}

func TestGitHubOrgApprovalAndRequest(t *testing.T) {
	e := githubEnv(t)
	if r := e.as("requester").get("/api/v1/github/orgs"); r.Code != 200 || len(r.json(t)["items"].([]any)) != 0 {
		t.Fatalf("pending leaked %d %s", r.Code, r.Body)
	}
	if r := e.as("admin").get("/api/v1/github/orgs"); r.Code != 200 || len(r.json(t)["pending"].([]any)) != 1 {
		t.Fatalf("admin pending %d %s", r.Code, r.Body)
	}
	body := `{"provider":"github","scope_key":"` + ghOrg + `","installation_id":"88","github":` + ghConfig + `,"protect_tag_key":"topic:terraform","protect_tag_value":"true","reason":"reviewed"}`
	if r := e.as("admin").post("/api/v1/admin/scopes", body); r.Code != 403 || r.errCode(t) != "OUT_OF_SCOPE" {
		t.Fatalf("installation mismatch %d %s", r.Code, r.Body)
	}
	e.approveGithub()
	c := e.as("requester")
	if r := c.get("/api/v1/github/orgs"); r.Code != 200 || len(r.json(t)["items"].([]any)) != 1 {
		t.Fatalf("approved orgs %d %s", r.Code, r.Body)
	}
	for _, tc := range []struct {
		key, kind, perm string
		status          int
	}{
		{ghRepo + "/collab/43", github.KindCollaborator, "read", 403},
		{ghOrg + "/repo/555/collab/42", github.KindCollaborator, "read", 403},
		{ghRepo + "/collab/42", github.KindCollaborator, "admin", 400},
		{ghRepo + "/collab/42", github.KindCollaborator, "read", 202},
	} {
		if r := c.post("/api/v1/requests", ghBody(tc.key, tc.kind, tc.perm, nil)); r.Code != tc.status {
			t.Errorf("%s %s=%d %s", tc.key, tc.perm, r.Code, r.Body)
		}
	}
	// Team scope includes ancestor repos and requires acknowledgment of the exact review.
	r := c.post("/api/v1/requests", ghBody(ghTeam+"/member/42", github.KindTeamMember, "member", []string{ghRepo}))
	if r.Code != 202 {
		t.Fatalf("team request %d %s", r.Code, r.Body)
	}
	id := r.json(t)["request_id"].(string)
	rv := e.as("approver").get("/api/v1/requests/" + id).json(t)["github_review"].(map[string]any)
	if rv["requires_ack"] != true || len(rv["computed_scope"].([]any)) != 2 {
		t.Fatal(rv)
	}
	path := "/api/v1/requests/" + id + "/approve"
	if r := e.as("approver").post(path, `{"version":1}`); r.Code != 409 || r.errCode(t) != "BROADER_SCOPE_REQUIRES_ACK" {
		t.Fatalf("no ack %d %s", r.Code, r.Body)
	}
	if r := e.as("approver").post(path, `{"version":1,"acknowledged_review_digest":"stale"}`); r.Code != 409 {
		t.Fatalf("stale ack %d %s", r.Code, r.Body)
	}
	if r := e.as("approver").post(path, `{"version":1,"acknowledged_review_digest":"`+rv["digest"].(string)+`"}`); r.Code != 202 {
		t.Fatalf("approve %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action='request.approved' AND payload->'github_review'->>'digest'=$1`, rv["digest"]); n != 1 {
		t.Fatalf("review binding missing: %d", n)
	}
}

func TestGitHubApprovalRechecksAndInvitationDeadline(t *testing.T) {
	e := githubEnv(t)
	e.approveGithub()
	c := e.as("requester")
	body := ghBody(ghRepo+"/temp-team/write/member/42", github.KindTempTeamMember, "write", nil)
	r := c.post("/api/v1/requests", body)
	if r.Code != 202 {
		t.Fatalf("temp team %d %s", r.Code, r.Body)
	}
	id := r.json(t)["request_id"].(string)
	e.exec(`UPDATE approved_provider_scopes SET github_config=jsonb_set(github_config,'{allow_temp_teams}','false') WHERE scope_key=$1`, ghOrg)
	if r := e.as("approver").post("/api/v1/requests/"+id+"/approve", `{"version":1}`); r.Code != 403 {
		t.Fatalf("changed config %d %s", r.Code, r.Body)
	}
	e.exec(`UPDATE approved_provider_scopes SET github_config=$1 WHERE scope_key=$2`, ghConfig, ghOrg)
	r = e.as("approver").post("/api/v1/requests/"+id+"/approve", `{"version":1}`)
	if r.Code != 202 {
		t.Fatalf("normal approver %d %s", r.Code, r.Body)
	}
	grant := r.json(t)["grant_id"].(string)
	e.exec(`INSERT INTO invites(grant_id,provider_invitation_id,deadline)VALUES($1,'test-invite',now()+interval '1 hour')`, grant)
	if r := c.get("/api/v1/grants/" + grant); r.Code != 200 || r.json(t)["invitation_deadline"] == nil {
		t.Fatalf("deadline %d %s", r.Code, r.Body)
	}
}

// TF-001: an existing team's join is reviewed against every repository it reaches, not only the requested one:
// each must be allowlisted at the team's permission and have fresh CONFIRMED_NON_TF evidence (fail closed).
func TestGitHubTeamReachChecked(t *testing.T) {
	for _, tc := range []struct {
		name, sql, code string
	}{
		{"extra repo protected", `UPDATE protected_resources SET tag_protected = true WHERE key = $1`, "PROTECTED_TERRAFORM"},
		{"extra repo without evidence", `DELETE FROM protected_resources WHERE key = $1`, "OWNERSHIP_UNKNOWN"},
		{"extra repo stale", `UPDATE protected_resources SET observed_at = now() - interval '2 days' WHERE key = $1`, "OWNERSHIP_UNKNOWN"},
		{"extra repo permission not allowlisted", `UPDATE resources SET metadata = jsonb_set(metadata, '{computed_repos}',
			'"[{\"repo_id\":5678,\"permission\":\"read\"},{\"repo_id\":9999,\"permission\":\"admin\"}]"') WHERE key = '` + ghTeam + `' AND $1 <> ''`, "OUT_OF_SCOPE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := githubEnv(t)
			e.approveGithub()
			e.exec(tc.sql, ghOther)
			r := e.as("requester").post("/api/v1/requests", ghBody(ghTeam+"/member/42", github.KindTeamMember, "member", []string{ghRepo}))
			if r.Code != 403 || r.errCode(t) != tc.code {
				t.Fatalf("team request %d %s, want 403 %s", r.Code, r.Body, tc.code)
			}
		})
	}
}

type fakeGitHubLink struct{ err error }

func (fakeGitHubLink) AuthorizeURL(state, challenge string) string {
	return "https://fake.test/authorize?" + url.Values{"state": {state}, "code_challenge": {challenge}}.Encode()
}
func (f fakeGitHubLink) Complete(context.Context, string, string) (githublink.User, error) {
	return githublink.User{ID: 42, Login: "octocat"}, f.err
}

func TestGitHubLinkSingleUseAndIdentityBinding(t *testing.T) {
	e := githubEnv(t, func(d *api.Deps) { d.GitHubLink = fakeGitHubLink{} })
	c := e.as("requester")
	r := c.get("/api/v1/github/link/authorize")
	if r.Code != 200 {
		t.Fatalf("authorize %d %s", r.Code, r.Body)
	}
	u, err := url.Parse(r.json(t)["authorize_url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	state := u.Query().Get("state")
	if len(state) != 43 || u.Query().Get("code_challenge") == "" {
		t.Fatal("state/PKCE missing")
	}
	if n := e.count(`SELECT count(*) FROM github_link_states WHERE state_hash=$1`, fmt.Sprintf("%x", sha256.Sum256([]byte(state)))); n != 1 {
		t.Fatal("state hash not stored")
	}
	body := `{"code":"test-code","state":"` + state + `"}`
	if r := e.as("requester2").post("/api/v1/github/link/complete", body); r.Code != 400 {
		t.Fatalf("foreign state %d %s", r.Code, r.Body)
	}
	if r := c.post("/api/v1/github/link/complete", body); r.Code != 202 {
		t.Fatalf("complete %d %s", r.Code, r.Body)
	}
	if r := c.post("/api/v1/github/link/complete", body); r.Code != 400 {
		t.Fatalf("state replay %d %s", r.Code, r.Body)
	}
	if r := c.get("/api/v1/github/link"); r.Code != 200 || r.json(t)["linked"] != true {
		t.Fatalf("link status %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action='identity.github_linked'`); n != 1 {
		t.Fatal("link audit missing")
	}
	// A fresh proof for the same account is allowed for the same identity.
	r = c.get("/api/v1/github/link/authorize")
	u, _ = url.Parse(r.json(t)["authorize_url"].(string))
	if r := c.post("/api/v1/github/link/complete", `{"code":"c","state":"`+u.Query().Get("state")+`"}`); r.Code != 202 {
		t.Fatalf("same-account proof %d %s", r.Code, r.Body)
	}

	// The same GitHub user cannot be linked to another LeaseGate identity.
	other := e.as("requester2")
	r = other.get("/api/v1/github/link/authorize")
	u, _ = url.Parse(r.json(t)["authorize_url"].(string))
	if r := other.post("/api/v1/github/link/complete", `{"code":"c","state":"`+u.Query().Get("state")+`"}`); r.Code != 409 {
		t.Fatalf("linked elsewhere %d %s", r.Code, r.Body)
	}
}

func TestGitHubLinkExchangeFailureConsumesState(t *testing.T) {
	e := githubEnv(t, func(d *api.Deps) { d.GitHubLink = fakeGitHubLink{err: errors.New("redacted upstream failure")} })
	c := e.as("requester")
	r := c.get("/api/v1/github/link/authorize")
	u, _ := url.Parse(r.json(t)["authorize_url"].(string))
	state := u.Query().Get("state")
	body := `{"code":"c","state":"` + state + `"}`
	if r := c.post("/api/v1/github/link/complete", body); r.Code != 503 {
		t.Fatalf("down %d %s", r.Code, r.Body)
	}
	if r := c.post("/api/v1/github/link/complete", body); r.Code != 400 {
		t.Fatalf("failure replay %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM identity_mappings WHERE provider='github'`); n != 0 {
		t.Fatal("failed exchange stored a mapping")
	}
	// Expiry is checked before exchange.
	r = c.get("/api/v1/github/link/authorize")
	u, _ = url.Parse(r.json(t)["authorize_url"].(string))
	state = u.Query().Get("state")
	e.exec(`UPDATE github_link_states SET created_at=now()-interval '20 minutes',expires_at=now()-interval '10 minutes'`)
	if r := c.post("/api/v1/github/link/complete", `{"code":"c","state":"`+state+`"}`); r.Code != 400 {
		t.Fatalf("expired %d %s", r.Code, r.Body)
	}
}

func TestGitHubDriftReview(t *testing.T) {
	e := githubEnv(t)
	var id uuid.UUID
	if err := e.pool.QueryRow(context.Background(), `INSERT INTO drift_events(provider,edge_key,kind)VALUES('github',$1,'GITHUB_TEAM_SCOPE_CHANGED')RETURNING id`, ghTeam+"/member/42").Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"admin", "auditor"} {
		if r := e.as(who).get("/api/v1/admin/drift-events?provider=github&review_status=OPEN"); r.Code != 200 || len(r.json(t)["items"].([]any)) != 1 {
			t.Fatalf("%s list %d %s", who, r.Code, r.Body)
		}
	}
	path := "/api/v1/admin/drift-events/" + id.String() + "/review"
	if r := e.as("auditor").post(path, `{"review_status":"RESOLVED","resolution":"reviewed externally"}`); r.Code != 403 {
		t.Fatalf("auditor write %d %s", r.Code, r.Body)
	}
	if r := e.as("admin").post(path, `{"review_status":"RESOLVED","resolution":"reviewed externally"}`); r.Code != 202 {
		t.Fatalf("review %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE action='config.drift_review' AND code='ALLOW'`); n != 1 {
		t.Fatal("configuration decision missing")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action='drift.reviewed'`); n != 1 {
		t.Fatal("review audit missing")
	}
	if r := e.as("admin").get("/api/v1/admin/drift-events?review_status=RESOLVED"); r.Code != 200 || !strings.Contains(string(r.Body), "reviewed externally") {
		t.Fatalf("resolved list %d %s", r.Code, r.Body)
	}
}
