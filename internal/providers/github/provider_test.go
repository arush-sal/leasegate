package github_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/providers/github/ghfake"
)

// Every test talks HTTP to ghfake through the real go-github Client: no
// GitHub call is ever made.

type env struct {
	t                   *testing.T
	f                   *ghfake.Fake
	p                   *github.Provider
	c                   *github.Client
	org, inst, repo     int64
	alice, bob, outside int64
}

func newEnv(t *testing.T) *env {
	t.Helper()
	f := ghfake.New(t)
	org, inst := f.AddOrg("acme")
	x := &env{t: t, f: f, org: org, inst: inst}
	x.c = github.NewClient(ghfake.AppID, f.Key, f.URL, func(_ context.Context, o int64) (int64, error) {
		if o != org {
			return 0, fmt.Errorf("%w: org %d not approved", providers.ErrPermanent, o)
		}
		return inst, nil
	})
	x.p = github.New(x.c)
	x.repo = f.AddRepo(org, "api", []string{"backend"}, map[string]string{"owner": "platform"})
	x.alice = f.AddUser("alice", org)
	x.bob = f.AddUser("bob", org)
	x.outside = f.AddUser("olga")
	return x
}

func (x *env) op(e github.Edge, ent domain.Entitlement) providers.Operation {
	return providers.Operation{ID: uuid.New(), Kind: providers.OpApply, PrincipalID: fmt.Sprint(e.User),
		Target:      providers.Target{Provider: domain.ProviderGitHub, EdgeKey: e.Key(), PrincipalID: fmt.Sprint(e.User)},
		Entitlement: ent}
}

func collabEnt(perm string) domain.Entitlement {
	return domain.Entitlement{Kind: github.KindCollaborator, Permission: perm}
}

func ctx() context.Context { return context.Background() }

// must panics on err (a panicking test fails).
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestAPIHasNoOrgMembershipWrite(t *testing.T) {
	writes := []string{"AddCollaborator", "AddTeamMember", "CreateTeam", "DeleteInvitation", "DeleteTeam", "RemoveCollaborator",
		"RemoveTeamMember", "SetTeamRepo"}
	typ := reflect.TypeFor[github.API]()
	var got []string
	for i := range typ.NumMethod() {
		n := typ.Method(i).Name
		for _, verb := range []string{"Add", "Remove", "Delete", "Create", "Set", "Update", "Invite", "Edit", "Put", "Convert", "Transfer"} {
			if strings.HasPrefix(n, verb) {
				got = append(got, n)
			}
		}
		if strings.Contains(n, "Org") && n != "Org" && n != "OrgMembers" && n != "OrgMembership" {
			t.Errorf("unexpected org method %s", n)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, writes) {
		t.Fatalf("API writes %v, want exactly %v (no org membership or invitation write, GH-017)", got, writes)
	}
}

func TestClientInstallationScopedTokens(t *testing.T) {
	x := newEnv(t)
	other, _ := x.f.AddOrg("evil")
	otherRepo := x.f.AddRepo(other, "secret", nil, nil)
	if _, err := x.c.Repo(ctx(), x.org, otherRepo); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("cross-org repo read: %v", err)
	}
	if _, err := x.c.Org(ctx(), other); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("unapproved org: %v", err)
	}
	is := must(x.c.Installations(ctx()))
	if len(is) != 2 || is[0].OrgID != x.org || is[0].ID != x.inst || is[0].OrgLogin != "acme" {
		t.Fatalf("installations %+v", is)
	}
	r := must(x.c.Repo(ctx(), x.org, x.repo))
	if r.Name != "api" || r.Properties["owner"] != "platform" || !slices.Equal(r.Topics, []string{"backend"}) {
		t.Fatalf("repo %+v", r)
	}
	if len(x.f.Snapshot().Unexpected) != 0 {
		t.Fatalf("unexpected routes %v", x.f.Snapshot().Unexpected)
	}
}

func TestClassify(t *testing.T) {
	x := newEnv(t)
	e := github.Edge{Kind: github.EdgeCollaborator, Org: x.org, Repo: x.repo, User: x.alice}
	x.f.Mutate(func(s *ghfake.State) { s.Deny["PUT /repos/acme/api/collaborators/alice"] = 403 })
	if _, err := x.p.Apply(ctx(), x.op(e, collabEnt("read"))); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("org policy 403: %v, want permanent (GH-020)", err)
	}
	x.f.Mutate(func(s *ghfake.State) {
		delete(s.Deny, "PUT /repos/acme/api/collaborators/alice")
		s.Fail["PUT /repos/acme/api/collaborators/alice"] = 502
	})
	if _, err := x.p.Apply(ctx(), x.op(e, collabEnt("read"))); err == nil || errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("502: %v, want transient", err)
	}
}

func TestCollaboratorDirectAddLifecycle(t *testing.T) {
	x := newEnv(t)
	e := github.Edge{Kind: github.EdgeCollaborator, Org: x.org, Repo: x.repo, User: x.alice}
	op := x.op(e, collabEnt("write"))
	pre := must(x.p.Inspect(ctx(), op.Target))
	if pre.Present || pre.Invitation != "" || pre.Attributes[github.AttrOrgMembership] != "active" {
		t.Fatalf("pre %+v", pre)
	}
	if r := must(x.p.Apply(ctx(), op)); r.Outcome != providers.OutcomeApplied {
		t.Fatalf("apply %+v", r)
	}
	v := must(x.p.VerifyApply(ctx(), op))
	if !v.Present || !v.MatchesExpected || v.Observed.Hash == "" || v.Observed.Attributes[github.MetaPermission] != "write" {
		t.Fatalf("verify %+v", v)
	}
	// River at-least-once: a second Apply never writes again.
	n := x.f.WritesCount()
	if r := must(x.p.Apply(ctx(), op)); r.Outcome != providers.OutcomeNoopAlreadyPresent || x.f.WritesCount() != n {
		t.Fatalf("re-apply %+v, writes %d -> %d", r, n, x.f.WritesCount())
	}
	op.Kind = providers.OpRevoke
	if r := must(x.p.Revoke(ctx(), op)); r.Outcome != providers.OutcomeApplied {
		t.Fatalf("revoke %+v", r)
	}
	if v := must(x.p.VerifyRevoke(ctx(), op)); v.Present || !v.MatchesExpected {
		t.Fatalf("verify revoke %+v", v)
	}
}

// T-15 / GH-011: an existing direct collaborator is never upgraded (the PUT
// upserts), and an open invitation is never written over.
func TestCollaboratorNeverWritesOverExisting(t *testing.T) {
	x := newEnv(t)
	x.f.Mutate(func(s *ghfake.State) { s.Repos[x.repo].Collabs[x.alice] = "read" })
	e := github.Edge{Kind: github.EdgeCollaborator, Org: x.org, Repo: x.repo, User: x.alice}
	if r := must(x.p.Apply(ctx(), x.op(e, collabEnt("write")))); r.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatalf("apply over read collaborator %+v", r)
	}
	ob := github.Edge{Kind: github.EdgeCollaborator, Org: x.org, Repo: x.repo, User: x.outside}
	x.f.Invite(x.repo, x.outside, "read")
	if _, err := x.p.Apply(ctx(), x.op(ob, collabEnt("write"))); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("apply over open invitation: %v", err)
	}
	if s := x.f.Snapshot(); s.Repos[x.repo].Collabs[x.alice] != "read" || len(s.Writes) != 0 {
		t.Fatalf("existing access mutated: %+v writes %v", s.Repos[x.repo].Collabs, s.Writes)
	}
	// A changed role is never removed.
	op := x.op(e, collabEnt("write"))
	op.Kind = providers.OpRevoke
	if _, err := x.p.Revoke(ctx(), op); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("revoke of a read collaborator for a write grant: %v", err)
	}
}

// ADR-0014/0019 conformance (the providers contract_test shape): a pending
// invitation and the edge from accepting it are attributed to the issuing op
// only with the recorded invitation id, never without it.
func TestInvitationAcceptanceEvidence(t *testing.T) {
	x := newEnv(t)
	e := github.Edge{Kind: github.EdgeCollaborator, Org: x.org, Repo: x.repo, User: x.outside}
	op := x.op(e, collabEnt("triage"))
	r := must(x.p.Apply(ctx(), op))
	if r.Outcome != providers.OutcomeInvited || r.InvitationID == "" {
		t.Fatalf("apply %+v, want INVITED", r)
	}
	bare := must(x.p.VerifyApply(ctx(), op))
	if bare.Present || bare.Observed.Invitation != r.InvitationID || bare.Observed.CreatedByOperation != uuid.Nil {
		t.Fatalf("without the recorded id: %+v", bare.Observed)
	}
	op.Precondition.Invitation = r.InvitationID
	v := must(x.p.VerifyApply(ctx(), op))
	if v.Present || v.Observed.Invitation != r.InvitationID || v.Observed.CreatedByOperation != op.ID {
		t.Fatalf("pending readback %+v", v.Observed)
	}
	if !x.f.Accept(x.repo, x.outside) {
		t.Fatal("no invitation to accept")
	}
	// Codex P4 H5: once the invitation is gone nothing attributes the
	// collaborator to it (an admin may have cancelled it and added the user).
	v = must(x.p.VerifyApply(ctx(), op))
	if !v.Present || !v.MatchesExpected || v.Observed.CreatedByOperation != uuid.Nil {
		t.Fatalf("accepted readback attributed: %+v", v)
	}
	// Another op (or an edge at a different permission) is never attributed.
	other := op
	other.ID = uuid.New()
	other.Precondition.Invitation = "999999"
	x.f.Mutate(func(s *ghfake.State) { s.Repos[x.repo].Collabs[x.outside] = "write" })
	if v := must(x.p.VerifyApply(ctx(), op)); v.MatchesExpected || v.Observed.CreatedByOperation != uuid.Nil {
		t.Fatalf("changed permission attributed: %+v", v.Observed)
	}
}

func TestCancelInvitationOnlyOurs(t *testing.T) {
	x := newEnv(t)
	e := github.Edge{Kind: github.EdgeCollaborator, Org: x.org, Repo: x.repo, User: x.outside}
	op := x.op(e, collabEnt("read"))
	r := must(x.p.Apply(ctx(), op))
	foreign := x.f.Invite(x.repo, x.bob, "read")
	if c := must(x.p.CancelInvitation(ctx(), op, fmt.Sprint(foreign))); c.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatalf("another user's invitation cancelled: %+v", c)
	}
	if c := must(x.p.CancelInvitation(ctx(), op, r.InvitationID)); c.Outcome != providers.OutcomeApplied {
		t.Fatalf("cancel %+v", c)
	}
	if c := must(x.p.CancelInvitation(ctx(), op, r.InvitationID)); c.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatalf("second cancel %+v", c)
	}
	if o := must(x.p.Inspect(ctx(), op.Target)); o.Invitation != "" || o.Present {
		t.Fatalf("after cancel %+v", o)
	}
	if s := x.f.Snapshot(); len(s.Repos[x.repo].Invitations) != 1 {
		t.Fatalf("invitations %+v", s.Repos[x.repo].Invitations)
	}
}

func teamEnt(perm string) domain.Entitlement {
	return domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember, GitHub: &domain.GitHubEntitlement{Repos: []string{perm}}}
}

// T-20 / GH-017: a non-member (or a pending one) is never added to a team:
// that PUT would send an org invitation.
func TestTeamOrgMembershipBlocks(t *testing.T) {
	x := newEnv(t)
	tm := x.f.AddTeam(x.org, "devs", 0)
	pending := x.f.AddUser("pat")
	x.f.Mutate(func(s *ghfake.State) { s.Orgs[x.org].Members[pending] = "pending" })
	for _, u := range []int64{x.outside, pending} {
		for _, e := range []github.Edge{{Kind: github.EdgeTeamMember, Org: x.org, Team: tm, User: u},
			{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "read", User: u}} {
			ent := teamEnt(github.RepoKey(x.org, x.repo))
			if e.Kind == github.EdgeTempTeamMember {
				ent = domain.Entitlement{Kind: github.KindTempTeamMember, Permission: "read"}
			}
			if _, err := x.p.Apply(ctx(), x.op(e, ent)); !github.IsOrgMembershipError(err) || !errors.Is(err, providers.ErrPermanent) {
				t.Fatalf("%s: %v, want ErrOrgMembership", e.Key(), err)
			}
		}
	}
	if s := x.f.Snapshot(); s.OrgInvitesSent != 0 || len(s.Writes) != 0 {
		t.Fatalf("org invitations %d, writes %v", s.OrgInvitesSent, s.Writes)
	}
}

// T-19 / GH-019: an IdP-synced team is never mutated.
func TestTeamIDPSyncedNeverMutated(t *testing.T) {
	x := newEnv(t)
	tm := x.f.AddTeam(x.org, "sso", 0)
	ext := x.f.AddTeam(x.org, "emu", 0)
	x.f.Mutate(func(s *ghfake.State) { s.Teams[tm].Synced = true; s.Teams[ext].ExternalGrp = true })
	for _, id := range []int64{tm, ext} {
		e := github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: id, User: x.alice}
		if _, err := x.p.Apply(ctx(), x.op(e, teamEnt(github.RepoKey(x.org, x.repo)))); !errors.Is(err, providers.ErrPermanent) {
			t.Fatalf("synced team %d apply: %v", id, err)
		}
		if o := must(x.p.Inspect(ctx(), x.op(e, domain.Entitlement{}).Target)); o.Attributes[github.AttrIDPSynced] != "true" {
			t.Fatalf("synced attr %+v", o.Attributes)
		}
	}
	if w := x.f.Snapshot().Writes; len(w) != 0 {
		t.Fatalf("writes %v", w)
	}
}

func TestExistingTeamMembership(t *testing.T) {
	x := newEnv(t)
	parent := x.f.AddTeam(x.org, "eng", 0)
	tm := x.f.AddTeam(x.org, "devs", parent)
	other := x.f.AddRepo(x.org, "infra", nil, nil)
	x.f.Mutate(func(s *ghfake.State) { s.Teams[tm].Repos[x.repo] = "write"; s.Teams[parent].Repos[other] = "read" })
	e := github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: tm, User: x.alice}
	op := x.op(e, teamEnt(github.RepoKey(x.org, x.repo)))
	if r := must(x.p.Apply(ctx(), op)); r.Outcome != providers.OutcomeApplied {
		t.Fatalf("apply %+v", r)
	}
	v := must(x.p.VerifyApply(ctx(), op))
	want := fmt.Sprintf(`[{"repo_id":%d,"permission":"write"},{"repo_id":%d,"permission":"read"}]`, x.repo, other)
	if !v.Present || !v.MatchesExpected || v.Observed.Attributes[github.AttrTeamRepos] != want {
		t.Fatalf("verify %+v", v)
	}
	// Live tags of every repo the team reaches (incl. the parent's), for the worker's fresh protect-tag check.
	var tags map[string]map[string]string
	if err := json.Unmarshal([]byte(v.Observed.Attributes[github.AttrTeamRepoTags]), &tags); err != nil || len(tags) != 2 ||
		tags[fmt.Sprint(other)] == nil || len(tags[fmt.Sprint(other)]) != 0 ||
		tags[fmt.Sprint(x.repo)]["owner"] != "platform" || tags[fmt.Sprint(x.repo)]["topic:backend"] != "true" {
		t.Fatalf("team repo tags %q (%v)", v.Observed.Attributes[github.AttrTeamRepoTags], err)
	}
	if s := x.f.Snapshot(); s.Teams[tm].Repos[x.repo] != "write" || len(s.Teams[tm].Repos) != 1 {
		t.Fatalf("existing team repos changed: %+v", s.Teams[tm].Repos)
	}
	// T-16: a member who was already there is never claimed.
	be := github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: tm, User: x.bob}
	x.f.Mutate(func(s *ghfake.State) { s.Teams[tm].Members[x.bob] = "member" })
	if r := must(x.p.Apply(ctx(), x.op(be, teamEnt(github.RepoKey(x.org, x.repo))))); r.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatalf("preexisting member %+v", r)
	}
	op.Kind = providers.OpRevoke
	if r := must(x.p.Revoke(ctx(), op)); r.Outcome != providers.OutcomeApplied {
		t.Fatalf("revoke %+v", r)
	}
	if s := x.f.Snapshot(); s.Teams[tm].Members[x.bob] != "member" || s.Teams[tm].Members[x.alice] != "" {
		t.Fatalf("members %+v", s.Teams[tm].Members)
	}
}

func tempEnt(perm string) domain.Entitlement {
	return domain.Entitlement{Kind: github.KindTempTeamMember, Permission: perm}
}

// T-22 / GH-008/015: one shared broker team per (repo, permission), deleted
// only with no members, no child team and no other repository.
func TestTempTeamLifecycle(t *testing.T) {
	x := newEnv(t)
	ea := github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "write", User: x.alice}
	eb := ea
	eb.User = x.bob
	opA, opB := x.op(ea, tempEnt("write")), x.op(eb, tempEnt("write"))
	if r := must(x.p.Apply(ctx(), opA)); r.Outcome != providers.OutcomeApplied {
		t.Fatalf("apply %+v", r)
	}
	tm := must(x.c.TeamBySlug(ctx(), x.org, github.TempTeamSlug(x.repo, "write")))
	if tm == nil || tm.Privacy != "secret" || tm.ParentID != 0 || github.BrokerOperation(tm) != opA.ID.String() {
		t.Fatalf("team %+v", tm)
	}
	if v := must(x.p.VerifyApply(ctx(), opA)); !v.Present || !v.MatchesExpected {
		t.Fatalf("verify %+v", v)
	}
	opB.Precondition = must(x.p.Inspect(ctx(), opB.Target)) // the worker's recheck readback
	if r := must(x.p.Apply(ctx(), opB)); r.Outcome != providers.OutcomeApplied {
		t.Fatalf("second member %+v", r)
	}
	if n := len(x.f.Snapshot().Teams); n != 1 {
		t.Fatalf("%d teams, want one shared", n)
	}
	for _, op := range []providers.Operation{opA, opB} {
		op.Kind = providers.OpRevoke
		if r := must(x.p.Revoke(ctx(), op)); r.Outcome != providers.OutcomeApplied {
			t.Fatalf("revoke %+v", r)
		}
	}
	// An external member or another repository keeps the team.
	carol := x.f.AddUser("carol", x.org)
	x.f.Mutate(func(s *ghfake.State) { s.Teams[tm.ID].Members[carol] = "member" })
	if del, why := must2(t)(x.p.CleanupTempTeam(ctx(), opA.Target, opA.ID, tm.ID)); del || why != github.RetainExternal {
		t.Fatalf("cleanup with external member: %t %q", del, why)
	}
	x.f.Mutate(func(s *ghfake.State) {
		delete(s.Teams[tm.ID].Members, carol)
		s.Teams[tm.ID].Repos[x.f.AddRepoLocked(s, x.org)] = "read"
	})
	if del, why := must2(t)(x.p.CleanupTempTeam(ctx(), opA.Target, opA.ID, tm.ID)); del || why != github.RetainExternal {
		t.Fatalf("cleanup with another repo: %t %q", del, why)
	}
	diffs := must(x.p.Reconcile(ctx(), providers.Scope{Provider: domain.ProviderGitHub, ScopeKey: github.OrgKey(x.org)}))
	if len(diffs) != 1 || diffs[0].Kind != github.DriftTempTeamExternal {
		t.Fatalf("reconcile %+v", diffs)
	}
	x.f.Mutate(func(s *ghfake.State) {
		for r := range s.Teams[tm.ID].Repos {
			if r != x.repo {
				delete(s.Teams[tm.ID].Repos, r)
			}
		}
	})
	if del, why := must2(t)(x.p.CleanupTempTeam(ctx(), opA.Target, opB.ID, tm.ID)); del || why != github.RetainEvidence {
		t.Fatalf("cleanup by a non-creator op: %t %q", del, why)
	}
	if del, why := must2(t)(x.p.CleanupTempTeam(ctx(), opA.Target, opA.ID, tm.ID)); !del || why != "" {
		t.Fatalf("cleanup: %t %q", del, why)
	}
	if n := len(x.f.Snapshot().Teams); n != 0 {
		t.Fatalf("%d teams left", n)
	}
}

// Codex P4 H4: a team recreated under the slug with a copied marker is not
// the one recorded: never reused, never deleted.
func TestTempTeamReplacedNotReused(t *testing.T) {
	x := newEnv(t)
	ea := github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "read", User: x.alice}
	eb := ea
	eb.User = x.bob
	opA, opB := x.op(ea, tempEnt("read")), x.op(eb, tempEnt("read"))
	must(x.p.Apply(ctx(), opA))
	old := must(x.c.TeamBySlug(ctx(), x.org, github.TempTeamSlug(x.repo, "read")))
	opB.Precondition = must(x.p.Inspect(ctx(), opB.Target))
	x.f.Mutate(func(s *ghfake.State) { delete(s.Teams, old.ID) })
	nt := x.f.AddTeam(x.org, old.Slug, 0)
	x.f.Mutate(func(s *ghfake.State) { s.Teams[nt].Description = old.Description; s.Teams[nt].Repos[x.repo] = "read" })
	n0 := x.f.WritesCount()
	if _, err := x.p.Apply(ctx(), opB); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("apply on a replaced team: %v", err)
	}
	if del, why := must2(t)(x.p.CleanupTempTeam(ctx(), opA.Target, opA.ID, old.ID)); del || why != github.RetainEvidence {
		t.Fatalf("cleanup of a replaced team: %t %q", del, why)
	}
	if x.f.WritesCount() != n0 {
		t.Fatal("replaced team written")
	}
}

// Codex P4 H3: a temp team that became IdP synced is never mutated.
func TestTempTeamIDPSyncedNeverMutated(t *testing.T) {
	x := newEnv(t)
	ea := github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "read", User: x.alice}
	eb := ea
	eb.User = x.bob
	opA, opB := x.op(ea, tempEnt("read")), x.op(eb, tempEnt("read"))
	must(x.p.Apply(ctx(), opA))
	tm := must(x.c.TeamBySlug(ctx(), x.org, github.TempTeamSlug(x.repo, "read")))
	x.f.Mutate(func(s *ghfake.State) { s.Teams[tm.ID].Synced = true })
	o := must(x.p.Inspect(ctx(), opA.Target))
	if o.Attributes[github.AttrIDPSynced] != "true" {
		t.Fatalf("synced attr %+v", o.Attributes)
	}
	if v := must(x.p.VerifyApply(ctx(), opA)); v.MatchesExpected {
		t.Fatal("synced temp team verified")
	}
	n0 := x.f.WritesCount()
	opB.Precondition = must(x.p.Inspect(ctx(), opB.Target))
	if _, err := x.p.Apply(ctx(), opB); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("apply: %v", err)
	}
	rev := opA
	rev.Kind = providers.OpRevoke
	if _, err := x.p.Revoke(ctx(), rev); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("revoke: %v", err)
	}
	x.f.Mutate(func(s *ghfake.State) { delete(s.Teams[tm.ID].Members, x.alice) })
	if del, why := must2(t)(x.p.CleanupTempTeam(ctx(), opA.Target, opA.ID, tm.ID)); del || why != github.RetainSynced {
		t.Fatalf("cleanup: %t %q", del, why)
	}
	if x.f.WritesCount() != n0 {
		t.Fatal("synced temp team written")
	}
}

// Codex P4 H7: a broker temp team is never written as an ordinary team.
func TestBrokerTeamNotAnOrdinaryTeam(t *testing.T) {
	x := newEnv(t)
	ea := github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "read", User: x.alice}
	must(x.p.Apply(ctx(), x.op(ea, tempEnt("read"))))
	tm := must(x.c.TeamBySlug(ctx(), x.org, github.TempTeamSlug(x.repo, "read")))
	e := github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: tm.ID, User: x.bob}
	if o := must(x.p.Inspect(ctx(), x.op(e, domain.Entitlement{}).Target)); o.Attributes[github.AttrBrokerTeam] != "true" {
		t.Fatalf("broker attr %+v", o.Attributes)
	}
	n0 := x.f.WritesCount()
	if _, err := x.p.Apply(ctx(), x.op(e, teamEnt(github.RepoKey(x.org, x.repo)))); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("apply: %v", err)
	}
	if x.f.WritesCount() != n0 {
		t.Fatal("broker team written as an ordinary team")
	}
}

// Codex P4 H6: a membership PUT that GitHub answers pending (the org
// membership was lost after the check) is taken back and refused.
func TestAddTeamMemberPendingTakenBack(t *testing.T) {
	x := newEnv(t)
	tm := x.f.AddTeam(x.org, "devs", 0)
	err := x.c.AddTeamMember(ctx(), x.org, tm, x.outside)
	if !github.IsOrgMembershipError(err) || !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("pending membership: %v", err)
	}
	if m := x.f.Snapshot().Teams[tm].Members[x.outside]; m != "" {
		t.Fatalf("pending team membership kept: %q", m)
	}
}

func must2(t *testing.T) func(bool, string, error) (bool, string) {
	return func(b bool, s string, err error) (bool, string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b, s
	}
}

// A team named like ours but without broker evidence is never used.
func TestTempTeamWithoutEvidenceRefused(t *testing.T) {
	x := newEnv(t)
	x.f.AddTeam(x.org, github.TempTeamSlug(x.repo, "read"), 0)
	e := github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "read", User: x.alice}
	if _, err := x.p.Apply(ctx(), x.op(e, tempEnt("read"))); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("apply on a squatted team: %v", err)
	}
	if w := x.f.Snapshot().Writes; len(w) != 0 {
		t.Fatalf("writes %v", w)
	}
}

func TestDiscover(t *testing.T) {
	x := newEnv(t)
	parent := x.f.AddTeam(x.org, "eng", 0)
	tm := x.f.AddTeam(x.org, "devs", parent)
	x.f.Mutate(func(s *ghfake.State) {
		s.Teams[parent].Repos[x.repo] = "read"
		s.Teams[tm].Members[x.bob] = "maintainer"
		s.Repos[x.repo].Collabs[x.alice] = "write"
	})
	x.f.Invite(x.repo, x.outside, "read")
	tempOp := x.op(github.Edge{Kind: github.EdgeTempTeamMember, Org: x.org, Repo: x.repo, Permission: "triage", User: x.alice},
		tempEnt("triage"))
	must(x.p.Apply(ctx(), tempOp))
	rs := must(providers.DiscoverAll(ctx(), x.p, providers.Scope{Provider: domain.ProviderGitHub, ScopeKey: github.OrgKey(x.org)}))
	by := map[string]providers.Resource{}
	for _, r := range rs {
		by[r.Key] = r
	}
	o := by[github.OrgKey(x.org)]
	if o.ProviderIDs[github.IDLogin] != "acme" || o.Metadata[github.MetaMemberIDs] != fmt.Sprintf("[%d,%d]", x.alice, x.bob) {
		t.Fatalf("org %+v", o)
	}
	r := by[github.RepoKey(x.org, x.repo)]
	if r.Tags["topic:backend"] != "true" || r.Tags["owner"] != "platform" || r.ProviderIDs[github.IDName] != "acme/api" ||
		r.Metadata[github.MetaPendingInvitees] != fmt.Sprintf("[%d]", x.outside) {
		t.Fatalf("repo %+v", r)
	}
	d := by[github.TeamKey(x.org, tm)]
	if d.Metadata[github.MetaParentTeamID] != fmt.Sprint(parent) || d.Metadata[github.MetaIDPSynced] != "false" ||
		d.Metadata[github.MetaComputedRepos] != fmt.Sprintf(`[{"repo_id":%d,"permission":"read"}]`, x.repo) ||
		d.Metadata[github.MetaBrokerCreated] != "false" {
		t.Fatalf("team %+v", d)
	}
	ce := by[github.Edge{Kind: github.EdgeCollaborator, Org: x.org, Repo: x.repo, User: x.alice}.Key()]
	if ce.Kind != "edge" || ce.Metadata[github.MetaPermission] != "write" ||
		!slices.Equal(ce.ParentKeys, []string{github.OrgKey(x.org), github.RepoKey(x.org, x.repo)}) {
		t.Fatalf("collab edge %+v", ce)
	}
	me := by[github.Edge{Kind: github.EdgeTeamMember, Org: x.org, Team: tm, User: x.bob}.Key()]
	if me.Metadata[github.MetaPermission] != "maintainer" || me.Metadata[github.MetaTeamMemberState] != "active" {
		t.Fatalf("member edge %+v", me)
	}
	if te, ok := by[tempOp.Target.EdgeKey]; !ok || te.Kind != "edge" {
		t.Fatalf("temp team edge missing: %v", slices.Collect(func(yield func(string) bool) {
			for k := range by {
				if !yield(k) {
					return
				}
			}
		}))
	}
	for k, r := range by {
		if strings.Contains(k, "/team/") && r.Kind == "resource" && r.Metadata[github.MetaTeamSlug] == github.TempTeamSlug(x.repo, "triage") &&
			r.Metadata[github.MetaBrokerCreated] != "true" {
			t.Fatalf("temp team not marked broker: %+v", r)
		}
	}
}

// counting counts the per-item reads and listings of each discovery chunk.
type counting struct {
	github.API
	calls map[string]int
}

func (c *counting) Repos(ctx context.Context, org int64) ([]github.Repo, error) {
	c.calls["Repos"]++
	return c.API.Repos(ctx, org)
}

func (c *counting) Teams(ctx context.Context, org int64) ([]github.Team, error) {
	c.calls["Teams"]++
	return c.API.Teams(ctx, org)
}

func (c *counting) Collaborators(ctx context.Context, org, repo int64) ([]github.Collaborator, error) {
	c.calls["Collaborators"]++
	return c.API.Collaborators(ctx, org, repo)
}

func (c *counting) TeamMembers(ctx context.Context, org, team int64) ([]int64, error) {
	c.calls["TeamMembers"]++
	return c.API.TeamMembers(ctx, org, team)
}

// A large org is discovered in chunks of at most DiscoverPageSize repositories or teams; the cursor resumes
// on a fresh adapter and the chunks add up to the whole org.
func TestDiscoverPages(t *testing.T) {
	x := newEnv(t)
	const n = 2*github.DiscoverPageSize + 3
	for i := range n - 1 { // newEnv added one repository
		x.f.AddRepo(x.org, fmt.Sprintf("r%02d", i), nil, nil)
	}
	for i := range n {
		x.f.AddTeam(x.org, fmt.Sprintf("t%02d", i), 0)
	}
	scope := providers.Scope{Provider: domain.ProviderGitHub, ScopeKey: github.OrgKey(x.org)}
	seen := map[string]bool{}
	cursor, chunks := "", 0
	for {
		c := &counting{API: x.c, calls: map[string]int{}}
		rs, next, err := github.New(c).Discover(ctx(), scope, cursor)
		if err != nil {
			t.Fatalf("chunk %d: %v", chunks, err)
		}
		for _, r := range rs {
			if seen[r.Key] {
				t.Fatalf("chunk %d repeats %s", chunks, r.Key)
			}
			seen[r.Key] = true
		}
		if c.calls["Repos"]+c.calls["Teams"] != 1 || c.calls["Collaborators"] > github.DiscoverPageSize ||
			c.calls["TeamMembers"] > github.DiscoverPageSize || (c.calls["Collaborators"] > 0) == (c.calls["TeamMembers"] > 0) {
			t.Fatalf("chunk %d calls %v", chunks, c.calls)
		}
		chunks++
		if next == "" {
			break
		}
		cursor = next
	}
	if want := 1 + 2*n; len(seen) != want || chunks != 6 || !seen[github.OrgKey(x.org)] {
		t.Fatalf("%d resources over %d chunks, want %d over 6", len(seen), chunks, want)
	}
	if _, _, err := x.p.Discover(ctx(), scope, "{"); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("bad cursor: %v, want permanent", err)
	}
}
