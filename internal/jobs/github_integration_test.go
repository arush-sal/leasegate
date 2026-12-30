//go:build integration

package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/providers/github/ghfake"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Every test here runs the real worker against PostgreSQL with the github
// adapter talking HTTP to ghfake through go-github: no GitHub call is ever
// made. These stand in for the Phase 4 sandbox exit gate (PENDING-SANDBOX).

var ghCfg = github.OrgConfig{AllowedPermissions: []string{"read", "triage", "write"}, AllowOutsideCollaborators: true,
	AllowTempTeams: true}

type ghEnv struct {
	*jobstest.Env
	f                  *ghfake.Fake
	w                  *jobs.Worker
	org, inst, repo    int64
	alice, olga, carol int64
}

// newGH: org acme (repo api, topic backend), alice and carol org members,
// olga an outsider; prep runs on the fake before discovery; e.User maps to
// mapTo ("alice" or "olga").
func newGH(t *testing.T, mapTo string, cfg github.OrgConfig, prep func(x *ghEnv), exclude ...string) *ghEnv {
	t.Helper()
	e := jobstest.New(t, "")
	f := ghfake.New(t)
	x := &ghEnv{Env: e, f: f, w: e.Worker(jobstest.Fast)}
	x.org, x.inst = f.AddOrg("acme")
	x.repo = f.AddRepo(x.org, "api", []string{"backend"}, nil)
	x.alice = f.AddUser("alice", x.org)
	x.carol = f.AddUser("carol", x.org)
	x.olga = f.AddUser("olga")
	if prep != nil {
		prep(x)
	}
	e.GitHub(x.w, f, x.org, x.inst, cfg, exclude...)
	switch mapTo {
	case "alice":
		e.MapGitHub(x.alice, "alice")
	case "olga":
		e.MapGitHub(x.olga, "olga")
	}
	return x
}

func (x *ghEnv) collab(user int64) string {
	return github.Edge{Kind: github.EdgeCollaborator, Org: x.org, Repo: x.repo, User: user}.Key()
}

// want checks state and reason ("*": any reason).
func (x *ghEnv) want(g db.Grant, state domain.GrantState, reason string) {
	x.T.Helper()
	if s, r := x.State(g.ID); s != string(state) || (reason != "*" && r != reason) {
		x.T.Fatalf("grant %s/%s, want %s/%s", s, r, state, reason)
	}
}

func (x *ghEnv) provision(g db.Grant) {
	x.T.Helper()
	if err := provision(x.T.(*testing.T), x.w, g.ID); err != nil {
		x.T.Fatal(err)
	}
}

// provisionUntil runs Provision until the grant reaches state (an invited
// grant keeps snoozing).
func (x *ghEnv) provisionUntil(g db.Grant, state domain.GrantState) {
	x.T.Helper()
	var snooze *river.JobSnoozeError
	for range 50 {
		err := x.w.Provision(context.Background(), g.ID)
		if err != nil && !errors.As(err, &snooze) {
			x.T.Fatal(err)
		}
		if s, _ := x.State(g.ID); s == string(state) {
			return
		}
	}
	s, r := x.State(g.ID)
	x.T.Fatalf("grant %s/%s, want %s", s, r, state)
}

func (x *ghEnv) revoke(g db.Grant, op string) {
	x.T.Helper()
	for range 20 {
		err := x.w.Revoke(context.Background(), g.ID, op)
		if err == nil {
			return
		}
		if !errors.Is(err, jobs.ErrStillPresent) {
			x.T.Fatal(err)
		}
		op = ""
	}
	x.T.Fatal("revoke never settled")
}

// reconcile runs one reconcile pass (expiry, invitation deadlines).
func (x *ghEnv) reconcile() {
	x.T.Helper()
	c, err := x.w.NewClient()
	if err != nil {
		x.T.Fatal(err)
	}
	if _, err := x.w.Reconcile(context.Background(), c); err != nil {
		x.T.Fatal(err)
	}
}

func (x *ghEnv) expire(g db.Grant) {
	x.T.Helper()
	if _, err := x.Pool.Exec(context.Background(), `UPDATE grants SET activated_at = activated_at - interval '2 hours',
		expires_at = expires_at - interval '2 hours' WHERE id = $1`, g.ID); err != nil {
		x.T.Fatal(err)
	}
	x.reconcile()
	x.revoke(g, jobs.RevokeExpire)
}

func (x *ghEnv) drift(kind string) int {
	x.T.Helper()
	if _, err := x.w.ProviderDrift(context.Background()); err != nil {
		x.T.Fatal(err)
	}
	return x.Count(`SELECT count(*) FROM drift_events WHERE provider = 'github' AND kind = $1 AND review_status = 'OPEN'`, kind)
}

func (x *ghEnv) alerts() int {
	return x.Count(`SELECT count(*) FROM outbox WHERE topic = $1`, jobs.TopicGitHubAdminAction)
}

func collabEnt(p string) domain.Entitlement {
	return domain.Entitlement{Kind: github.KindCollaborator, Permission: p}
}

func TestGitHubCollaboratorLifecycle(t *testing.T) {
	x := newGH(t, "alice", ghCfg, nil)
	g := x.GitHubGrant(x.collab(x.alice), collabEnt("write"), time.Hour)
	x.provision(g)
	x.want(g, domain.GrantActive, "")
	if role := x.f.Snapshot().Repos[x.repo].Collabs[x.alice]; role != "write" {
		t.Fatalf("role %q", role)
	}
	x.expire(g)
	x.want(g, domain.GrantRevoked, "")
	if _, ok := x.f.Snapshot().Repos[x.repo].Collabs[x.alice]; ok {
		t.Fatal("collaborator not removed")
	}
	if u := x.f.Snapshot().Unexpected; len(u) != 0 {
		t.Fatalf("unexpected GitHub routes %v", u)
	}
	x.VerifyChain("grant", g.ID)
}

// T-13 / GH-009: an outside collaborator's invitation is never access. Once
// accepted GitHub shows no evidence attributing the collaborator to our
// invitation (an admin may have cancelled it and added the user, Codex P4
// H5): the grant is held AMBIGUOUS_OWNERSHIP for review, never ACTIVE, never
// owned and nothing is removed.
func TestGitHubInvitationNotActiveUntilAccepted(t *testing.T) {
	x := newGH(t, "olga", ghCfg, nil)
	g := x.GitHubGrant(x.collab(x.olga), collabEnt("read"), time.Hour)
	x.provisionUntil(g, domain.GrantInvited)
	for range 3 {
		x.provisionUntil(g, domain.GrantInvited)
	}
	if n := x.Count(`SELECT count(*) FROM grants WHERE id = $1 AND activated_at IS NULL`, g.ID); n != 1 {
		t.Fatal("clock started on a pending invitation")
	}
	if n := x.Count(`SELECT count(*) FROM invites WHERE grant_id = $1 AND state = 'PENDING'`, g.ID); n != 1 {
		t.Fatalf("%d pending invites", n)
	}
	if !x.f.Accept(x.repo, x.olga) {
		t.Fatal("no invitation")
	}
	var cancel *river.JobCancelError
	if err := x.w.Provision(context.Background(), g.ID); !errors.As(err, &cancel) {
		t.Fatalf("provision after acceptance: %v, want held", err)
	}
	x.want(g, domain.GrantInvited, string(domain.ReasonAmbiguousOwnership))
	if n := x.Count(`SELECT count(*) FROM provider_assignments WHERE edge_key = $1 AND broker_created`, x.collab(x.olga)); n != 0 {
		t.Fatalf("%d owned assignments", n)
	}
	if n := x.Count(`SELECT count(*) FROM grants WHERE id = $1 AND activated_at IS NULL`, g.ID); n != 1 {
		t.Fatal("unattributed acceptance activated")
	}
	if x.f.Snapshot().Repos[x.repo].Collabs[x.olga] != "read" {
		t.Fatal("collaborator removed")
	}
}

// Codex P4 M1: an invitation accepted after its deadline is never recorded
// accepted, whatever the worker order: it waits for the expiry rollback.
func TestGitHubInvitationAcceptedPastDeadline(t *testing.T) {
	x := newGH(t, "olga", ghCfg, nil)
	g := x.GitHubGrant(x.collab(x.olga), collabEnt("read"), time.Hour)
	x.provisionUntil(g, domain.GrantInvited)
	if _, err := x.Pool.Exec(context.Background(), `UPDATE invites SET deadline = now() - interval '1 minute' WHERE grant_id = $1`,
		g.ID); err != nil {
		t.Fatal(err)
	}
	x.f.Accept(x.repo, x.olga)
	var snooze *river.JobSnoozeError
	if err := x.w.Provision(context.Background(), g.ID); !errors.As(err, &snooze) {
		t.Fatalf("provision past the deadline: %v, want snooze", err)
	}
	x.want(g, domain.GrantInvited, string(domain.ReasonInvitationPending))
	if n := x.Count(`SELECT count(*) FROM invites WHERE grant_id = $1 AND state = 'PENDING'`, g.ID); n != 1 {
		t.Fatal("expired invitation recorded accepted")
	}
}

// T-13/T-14: an invitation unaccepted by its deadline is cancelled at
// GitHub. One accepted after the deadline cannot be attributed to our
// invitation (Codex P4 H5): the rollback is held for review and the
// collaborator is never removed. Neither grant was ever ACTIVE.
func TestGitHubInvitationDeadline(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(fmt.Sprintf("accepted=%t", accepted), func(t *testing.T) {
			x := newGH(t, "olga", ghCfg, nil)
			g := x.GitHubGrant(x.collab(x.olga), collabEnt("read"), time.Hour)
			x.provisionUntil(g, domain.GrantInvited)
			if _, err := x.Pool.Exec(context.Background(), `UPDATE invites SET deadline = now() - interval '1 minute' WHERE grant_id = $1`,
				g.ID); err != nil {
				t.Fatal(err)
			}
			if accepted {
				x.f.Accept(x.repo, x.olga)
			}
			x.reconcile()
			if accepted {
				var cancel *river.JobCancelError
				if err := x.w.Revoke(context.Background(), g.ID, jobs.RevokeRollback); !errors.As(err, &cancel) {
					t.Fatalf("rollback of an unattributed acceptance: %v, want held", err)
				}
				if st, _ := x.State(g.ID); st == string(domain.GrantRevoked) {
					t.Fatal("unattributed collaborator rolled back")
				}
			} else {
				x.revoke(g, jobs.RevokeRollback)
				x.want(g, domain.GrantRevoked, string(domain.ReasonExpired))
			}
			s := x.f.Snapshot()
			if want := map[bool]string{true: "read"}[accepted]; len(s.Repos[x.repo].Invitations) != 0 || s.Repos[x.repo].Collabs[x.olga] != want {
				t.Fatalf("at GitHub: invitations %v collabs %v", s.Repos[x.repo].Invitations, s.Repos[x.repo].Collabs)
			}
			if n := x.Count(`SELECT count(*) FROM grants WHERE id = $1 AND activated_at IS NULL`, g.ID); n != 1 {
				t.Fatal("grant was activated")
			}
		})
	}
}

// T-15/T-16/T-23: preexisting direct and team access is observed, never
// claimed, upgraded or removed; a separately removable broker edge beside
// independent team access is revoked alone.
func TestGitHubPreexistingPreserved(t *testing.T) {
	var team int64
	x := newGH(t, "alice", ghCfg, func(x *ghEnv) {
		team = x.f.AddTeam(x.org, "devs", 0)
		x.f.Mutate(func(s *ghfake.State) {
			s.Repos[x.repo].Collabs[x.alice] = "read"
			s.Teams[team].Members[x.alice] = "member"
			s.Teams[team].Repos[x.repo] = "write"
		})
	})
	up := x.GitHubGrant(x.collab(x.alice), collabEnt("write"), time.Hour)
	x.provision(up)
	x.want(up, domain.GrantBlocked, string(domain.ReasonAlreadyHasAccess))
	tm := github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: team, User: x.alice}.Key()
	tg := x.GitHubGrant(tm, domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember,
		GitHub: &domain.GitHubEntitlement{Repos: []string{github.RepoKey(x.org, x.repo)}}}, time.Hour)
	x.provision(tg)
	x.want(tg, domain.GrantBlocked, string(domain.ReasonAlreadyHasAccess))
	if w := x.f.Snapshot().Writes; len(w) != 0 {
		t.Fatalf("writes %v", w)
	}
}

// T-23: a separately removable broker direct edge beside independent team
// access is ours and removed alone on expiry; the team access stays.
func TestGitHubDuplicateTeamAccessPreserved(t *testing.T) {
	var team int64
	x := newGH(t, "alice", ghCfg, func(x *ghEnv) {
		team = x.f.AddTeam(x.org, "devs", 0)
		x.f.Mutate(func(s *ghfake.State) {
			s.Teams[team].Members[x.alice] = "member"
			s.Teams[team].Repos[x.repo] = "write"
		})
	})
	g := x.GitHubGrant(x.collab(x.alice), collabEnt("triage"), time.Hour)
	x.provision(g)
	x.want(g, domain.GrantActive, "")
	x.expire(g)
	x.want(g, domain.GrantRevoked, "")
	s := x.f.Snapshot()
	if s.Teams[team].Members[x.alice] != "member" || s.Teams[team].Repos[x.repo] != "write" || s.Repos[x.repo].Collabs[x.alice] != "" {
		t.Fatalf("team %+v collabs %+v", s.Teams[team], s.Repos[x.repo].Collabs)
	}
}

// T-20 / GH-017/018: a missing org membership blocks with an admin alert;
// LeaseGate never invites anyone to the org.
func TestGitHubOrgMembershipBlocks(t *testing.T) {
	cfg := ghCfg
	cfg.AllowOutsideCollaborators = false
	var team int64
	x := newGH(t, "olga", cfg, func(x *ghEnv) {
		team = x.f.AddTeam(x.org, "devs", 0)
		x.f.Mutate(func(s *ghfake.State) { s.Teams[team].Repos[x.repo] = "read" })
	})
	for _, c := range []struct {
		edge string
		ent  domain.Entitlement
	}{
		{github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: team, User: x.olga}.Key(), domain.Entitlement{Kind: github.KindTeamMember,
			Permission: github.PermMember, GitHub: &domain.GitHubEntitlement{Repos: []string{github.RepoKey(x.org, x.repo)}}}},
		{github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "read", User: x.olga}.Key(),
			domain.Entitlement{Kind: github.KindTempTeamMember, Permission: "read"}},
		{x.collab(x.olga), collabEnt("read")},
	} {
		g := x.GitHubGrant(c.edge, c.ent, time.Hour)
		x.provision(g)
		x.want(g, domain.GrantBlocked, string(domain.ReasonExternalPrerequisite))
	}
	if s := x.f.Snapshot(); s.OrgInvitesSent != 0 || len(s.Writes) != 0 {
		t.Fatalf("org invitations %d, writes %v", s.OrgInvitesSent, s.Writes)
	}
	if n := x.alerts(); n != 3 {
		t.Fatalf("%d admin alerts", n)
	}
}

// T-21 / GH-020/021: an org policy refusal blocks and notifies, never bypassed.
func TestGitHubOrgPolicyBlocks(t *testing.T) {
	x := newGH(t, "alice", ghCfg, nil)
	x.f.Mutate(func(s *ghfake.State) { s.Deny["PUT /repos/acme/api/collaborators/alice"] = 422 })
	g := x.GitHubGrant(x.collab(x.alice), collabEnt("read"), time.Hour)
	x.provision(g)
	x.want(g, domain.GrantBlocked, string(domain.ReasonExternalPrerequisite))
	if n := x.alerts(); n != 1 {
		t.Fatalf("%d admin alerts", n)
	}
	if n := x.Count(`SELECT count(*) FROM provider_operations WHERE grant_id = $1 AND state = 'NOT_APPLIED'`, g.ID); n != 1 {
		t.Fatal("operation not closed NOT_APPLIED")
	}
}

// T-19 / GH-019: an IdP-synced team's membership is never mutated.
func TestGitHubIdPSyncedTeam(t *testing.T) {
	var team int64
	x := newGH(t, "alice", ghCfg, func(x *ghEnv) {
		team = x.f.AddTeam(x.org, "sso", 0)
		x.f.Mutate(func(s *ghfake.State) { s.Teams[team].Synced = true; s.Teams[team].Repos[x.repo] = "read" })
	})
	g := x.GitHubGrant(github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: team, User: x.alice}.Key(),
		domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember,
			GitHub: &domain.GitHubEntitlement{Repos: []string{github.RepoKey(x.org, x.repo)}}}, time.Hour)
	x.provision(g)
	x.want(g, domain.GrantBlocked, string(domain.ReasonOwnershipUnknown))
	if w := x.f.Snapshot().Writes; len(w) != 0 {
		t.Fatalf("writes %v", w)
	}
}

// Codex P4 H1: the approval binds the team's complete computed scope; a
// repository the team gains afterwards blocks provisioning.
func TestGitHubTeamScopeChangedAfterApproval(t *testing.T) {
	var team, infra int64
	x := newGH(t, "alice", ghCfg, func(x *ghEnv) {
		team = x.f.AddTeam(x.org, "devs", 0)
		infra = x.f.AddRepo(x.org, "infra", nil, nil)
		x.f.Mutate(func(s *ghfake.State) { s.Teams[team].Repos[x.repo] = "read" })
	})
	g := x.GitHubGrant(github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: team, User: x.alice}.Key(),
		domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember,
			GitHub: &domain.GitHubEntitlement{Repos: []string{github.RepoKey(x.org, x.repo)}}}, time.Hour)
	x.f.Mutate(func(s *ghfake.State) { s.Teams[team].Repos[infra] = "admin" })
	x.provision(g)
	x.want(g, domain.GrantBlocked, string(domain.ReasonScopeConflict))
	if w := x.f.Snapshot().Writes; len(w) != 0 {
		t.Fatalf("writes %v", w)
	}
}

// TF-001 / GH-005: joining an existing team reaches every repo in its scope, so every one (not only the requested
// repo) is checked on the fresh readback: allowlisted at the team's permission and free of the protect tag.
func TestGitHubTeamReachChecked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		perm  string
		after func(x *ghEnv, infra int64)
		want  domain.ReasonCode
	}{
		{"extra repo protected at GitHub since discovery", "read", func(x *ghEnv, infra int64) {
			x.f.Mutate(func(s *ghfake.State) { s.Repos[infra].Props[jobstest.ProtectKey] = jobstest.ProtectValue })
		}, domain.ReasonProtectedTerraform},
		{"extra repo permission not allowlisted", "admin", nil, domain.ReasonScopeConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var team, infra int64
			x := newGH(t, "alice", ghCfg, func(x *ghEnv) {
				team = x.f.AddTeam(x.org, "devs", 0)
				infra = x.f.AddRepo(x.org, "infra", nil, nil)
				x.f.Mutate(func(s *ghfake.State) { s.Teams[team].Repos[x.repo] = "read"; s.Teams[team].Repos[infra] = tc.perm })
			})
			g := x.GitHubGrant(github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: team, User: x.alice}.Key(),
				domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember,
					GitHub: &domain.GitHubEntitlement{Repos: []string{github.RepoKey(x.org, x.repo)}}}, time.Hour)
			if tc.after != nil {
				tc.after(x, infra)
			}
			x.provision(g)
			x.want(g, domain.GrantBlocked, string(tc.want))
			if w := x.f.Snapshot().Writes; len(w) != 0 {
				t.Fatalf("writes %v", w)
			}
		})
	}
}

// Codex P4 H7: a broker temp team requested as an ordinary team is refused.
func TestGitHubBrokerTeamAsOrdinaryTeam(t *testing.T) {
	var team int64
	x := newGH(t, "alice", ghCfg, func(x *ghEnv) {
		team = x.f.AddTeam(x.org, github.TempTeamSlug(x.repo, "read"), 0)
		x.f.Mutate(func(s *ghfake.State) {
			s.Teams[team].Description = github.BrokerMarker + "00000000-0000-4000-8000-000000000001"
			s.Teams[team].Repos[x.repo] = "read"
		})
	})
	g := x.GitHubGrant(github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: team, User: x.alice}.Key(),
		domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember,
			GitHub: &domain.GitHubEntitlement{Repos: []string{github.RepoKey(x.org, x.repo)}}}, time.Hour)
	n0 := x.f.WritesCount()
	x.provision(g)
	x.want(g, domain.GrantBlocked, string(domain.ReasonScopeConflict))
	if x.f.WritesCount() != n0 {
		t.Fatal("broker team written through the ordinary path")
	}
}

// Codex P4 H2: an admin EXCLUDED broker temp team is never mutated: no new
// member, no membership revocation, no deletion.
func TestGitHubTempTeamExcluded(t *testing.T) {
	x := newGH(t, "alice", ghCfg, nil)
	edge := github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "write", User: x.alice}
	g := x.GitHubGrant(edge.Key(), tempEnt("write"), time.Hour)
	x.provision(g)
	x.want(g, domain.GrantActive, "")
	x.Rediscover(x.w)
	var team int64
	for id := range x.f.Snapshot().Teams {
		team = id
	}
	x.Select(github.TeamKey(x.org, team), "EXCLUDED")
	n0 := x.f.WritesCount()
	g2 := x.GitHubGrant(edge.Key(), tempEnt("write"), time.Hour)
	x.provision(g2)
	x.want(g2, domain.GrantBlocked, string(domain.ReasonOwnershipUnknown))
	var cancel *river.JobCancelError
	if err := x.w.Revoke(context.Background(), g.ID, jobs.RevokeSurrender); !errors.As(err, &cancel) {
		t.Fatalf("revoke on an excluded team: %v, want held", err)
	}
	if x.f.WritesCount() != n0 || x.f.Snapshot().Teams[team] == nil {
		t.Fatal("excluded temp team mutated")
	}
}

func tempEnt(p string) domain.Entitlement {
	return domain.Entitlement{Kind: github.KindTempTeamMember, Permission: p}
}

// T-22 / GH-008/013/015: the temp team is created with evidence, shared,
// deleted after the last grant with dependencies clear, and kept (drift,
// review) when an external member joined.
func TestGitHubTempTeamLifecycle(t *testing.T) {
	x := newGH(t, "alice", ghCfg, nil)
	edge := github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "write", User: x.alice}.Key()
	g := x.GitHubGrant(edge, tempEnt("write"), time.Hour)
	x.provision(g)
	x.want(g, domain.GrantActive, "")
	s := x.f.Snapshot()
	if len(s.Teams) != 1 {
		t.Fatalf("teams %+v", s.Teams)
	}
	for _, tm := range s.Teams {
		if tm.Slug != github.TempTeamSlug(x.repo, "write") || tm.Privacy != "secret" || tm.Members[x.alice] != "member" ||
			tm.Repos[x.repo] != "write" {
			t.Fatalf("team %+v", tm)
		}
	}
	x.expire(g)
	x.want(g, domain.GrantRevoked, "")
	if s := x.f.Snapshot(); len(s.Teams) != 0 {
		t.Fatalf("temp team not deleted: %+v", s.Teams)
	}
	if n := x.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.github_temp_team_deleted'`, g.ID); n != 1 {
		t.Fatalf("deletion audited %d times", n)
	}

	// An external member: reported, and the team is kept after expiry.
	g2 := x.GitHubGrant(edge, tempEnt("write"), time.Hour)
	x.provision(g2)
	x.want(g2, domain.GrantActive, "")
	x.f.Mutate(func(s *ghfake.State) {
		for _, tm := range s.Teams {
			tm.Members[x.carol] = "member"
		}
	})
	if n := x.drift(github.DriftTempTeamExternal); n != 1 {
		t.Fatalf("%d TEMP_TEAM_EXTERNAL drift events", n)
	}
	x.expire(g2)
	x.want(g2, domain.GrantRevoked, "")
	s = x.f.Snapshot()
	if len(s.Teams) != 1 {
		t.Fatal("team with an external member deleted")
	}
	for _, tm := range s.Teams {
		if tm.Members[x.carol] != "member" || tm.Members[x.alice] != "" {
			t.Fatalf("members %+v", tm.Members)
		}
	}
	if n := x.Count(`SELECT count(*) FROM drift_events WHERE kind = $1`, github.DriftTempTeamRetained); n != 1 {
		t.Fatalf("%d TEMP_TEAM_RETAINED drift events", n)
	}
}

// T-18 / GH-022/023: a team that grows repo access after the grant is ACTIVE
// is drift for review; nothing is repaired.
func TestGitHubTeamScopeDrift(t *testing.T) {
	var team, infra int64
	x := newGH(t, "alice", ghCfg, func(x *ghEnv) {
		team = x.f.AddTeam(x.org, "devs", 0)
		infra = x.f.AddRepo(x.org, "infra", nil, nil)
		x.f.Mutate(func(s *ghfake.State) { s.Teams[team].Repos[x.repo] = "read" })
	})
	g := x.GitHubGrant(github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: team, User: x.alice}.Key(),
		domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember,
			GitHub: &domain.GitHubEntitlement{Repos: []string{github.RepoKey(x.org, x.repo)}}}, time.Hour)
	x.provision(g)
	x.want(g, domain.GrantActive, "")
	if n := x.drift(github.DriftTeamScopeChanged); n != 0 {
		t.Fatalf("%d drift before change", n)
	}
	x.f.Mutate(func(s *ghfake.State) { s.Teams[team].Repos[infra] = "write" })
	n0 := x.f.WritesCount()
	if n := x.drift(github.DriftTeamScopeChanged); n != 1 {
		t.Fatalf("%d TEAM_SCOPE_CHANGED", n)
	}
	x.f.Mutate(func(s *ghfake.State) { s.Teams[team].Members[x.alice] = "maintainer" })
	if n := x.drift(github.DriftPermissionChanged); n != 1 {
		t.Fatalf("%d PERMISSION_CHANGED", n)
	}
	if x.f.WritesCount() != n0 {
		t.Fatal("drift repaired something")
	}
	// The role changed: revocation never removes it (held for review).
	var cancel *river.JobCancelError
	if err := x.w.Revoke(context.Background(), g.ID, jobs.RevokeSurrender); !errors.As(err, &cancel) {
		t.Fatalf("revoke of a changed membership: %v, want held", err)
	}
	if s, _ := x.State(g.ID); s == string(domain.GrantRevoked) {
		t.Fatal("changed membership revoked")
	}
	if x.f.Snapshot().Teams[team].Members[x.alice] != "maintainer" {
		t.Fatal("changed membership removed")
	}
}

// TF-001 / ADR-0012: a repo protected by a custom property or a topic (at
// discovery, or added at GitHub since) is never mutated.
func TestGitHubProtectTopic(t *testing.T) {
	t.Run("custom property", func(t *testing.T) {
		x := newGH(t, "alice", ghCfg, func(x *ghEnv) {
			x.f.Mutate(func(s *ghfake.State) { s.Repos[x.repo].Props[jobstest.ProtectKey] = jobstest.ProtectValue })
		})
		g := x.GitHubGrant(x.collab(x.alice), collabEnt("read"), time.Hour)
		x.provision(g)
		x.want(g, domain.GrantBlocked, string(domain.ReasonProtectedTerraform))
	})
	t.Run("topic added at GitHub", func(t *testing.T) {
		x := newGH(t, "alice", ghCfg, nil)
		if _, err := x.Pool.Exec(context.Background(), `UPDATE approved_provider_scopes SET protect_tag_key = 'topic:terraform',
			protect_tag_value = 'true' WHERE provider = 'github'`); err != nil {
			t.Fatal(err)
		}
		x.f.Mutate(func(s *ghfake.State) { s.Repos[x.repo].Topics = append(s.Repos[x.repo].Topics, "terraform") })
		g := x.GitHubGrant(x.collab(x.alice), collabEnt("read"), time.Hour)
		x.provision(g)
		x.want(g, domain.GrantBlocked, string(domain.ReasonProtectedTerraform))
		if w := x.f.Snapshot().Writes; len(w) != 0 {
			t.Fatalf("writes %v", w)
		}
	})
}

// GH-002: discovery turns installations into pending scopes and never
// approves one; a changed installation on an approved org stops writes.
func TestGitHubInstallationRegistry(t *testing.T) {
	x := newGH(t, "alice", ghCfg, nil)
	other, otherInst := x.f.AddOrg("newco")
	x.Rediscover(x.w)
	if s := x.Str(`SELECT status || ':' || external_id FROM approved_provider_scopes WHERE scope_key = $1`, github.OrgKey(other)); s !=
		fmt.Sprintf("pending:%d", otherInst) {
		t.Fatalf("pending scope %q", s)
	}
	if n := x.Count(`SELECT count(*) FROM resources WHERE key LIKE $1`, github.OrgKey(other)+"%"); n != 0 {
		t.Fatalf("a pending org was discovered: %d resources", n)
	}
	x.f.Mutate(func(s *ghfake.State) {
		delete(s.Installs, x.inst)
		s.Installs[x.inst+1000] = x.org
	})
	if err := x.w.Discover(context.Background()); err == nil {
		t.Fatal("discovery through a removed installation succeeded")
	}
	if n := x.Count(`SELECT count(*) FROM drift_events WHERE kind = $1 AND edge_key = $2`, github.DriftInstallationChanged,
		github.OrgKey(x.org)); n != 1 {
		t.Fatalf("%d INSTALLATION_CHANGED", n)
	}
	g := x.GitHubGrant(x.collab(x.alice), collabEnt("read"), time.Hour)
	x.provision(g)
	if s, _ := x.State(g.ID); s != string(domain.GrantBlocked) {
		t.Fatalf("grant %s on a changed installation", s)
	}
}

// ID-003 / GH-012: no active github mapping naming the key's user, no write.
func TestGitHubUnmappedBlocks(t *testing.T) {
	x := newGH(t, "", ghCfg, nil)
	g := x.GitHubGrant(x.collab(x.alice), collabEnt("read"), time.Hour)
	x.provision(g)
	x.want(g, domain.GrantBlocked, string(domain.ReasonExternalPrerequisite))
	if w := x.f.Snapshot().Writes; len(w) != 0 {
		t.Fatalf("writes %v", w)
	}
}

// Force revoke overrides a protect tag but never the temp team's ownership
// checks: a tagged repo whose temp team an administrator EXCLUDED is refused,
// and the membership stays.
func TestGitHubForceRevokeTaggedExcludedTempTeam(t *testing.T) {
	x := newGH(t, "alice", ghCfg, nil)
	edge := github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "write", User: x.alice}
	g := x.GitHubGrant(edge.Key(), tempEnt("write"), time.Hour)
	x.provision(g)
	x.want(g, domain.GrantActive, "")
	x.Rediscover(x.w)
	var team int64
	for id := range x.f.Snapshot().Teams {
		team = id
	}
	x.Select(github.TeamKey(x.org, team), "EXCLUDED")
	x.f.Mutate(func(s *ghfake.State) { s.Repos[x.repo].Props[jobstest.ProtectKey] = jobstest.ProtectValue })
	n0 := x.f.WritesCount()
	a := jobs.RevokeArgs{GrantID: g.ID, Op: jobs.RevokeForce, Force: true, Operator: &x.Admin, Reason: "incident"}
	_ = x.w.RevokeJob(context.Background(), a)
	if x.f.WritesCount() != n0 || x.f.Snapshot().Teams[team].Members[x.alice] == "" {
		t.Fatal("force revoke removed a membership on an admin-excluded temp team behind a protect tag")
	}
	if s := x.Str(`SELECT state FROM grants WHERE id = $1`, g.ID); s == string(domain.GrantRevoked) {
		t.Fatalf("grant %s, want held (refused)", s)
	}
}
