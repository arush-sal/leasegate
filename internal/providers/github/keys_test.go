package github_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/github"
)

const (
	org    = "github/1234"
	repo   = org + "/repo/5678"
	team   = org + "/team/9"
	collab = repo + "/collab/42"
	member = team + "/member/42"
	temp   = repo + "/temp-team/write/member/42"
)

func TestKeysRoundTrip(t *testing.T) {
	for key, want := range map[string]struct {
		e       github.Edge
		parents []string
		kind    string
	}{
		collab: {github.Edge{Kind: github.EdgeCollaborator, Org: 1234, Repo: 5678, User: 42}, []string{org, repo}, github.KindCollaborator},
		member: {github.Edge{Kind: github.EdgeTeamMember, Org: 1234, Team: 9, User: 42}, []string{org, team}, github.KindTeamMember},
		temp: {github.Edge{Kind: github.EdgeTempTeamMember, Org: 1234, Repo: 5678, User: 42, Permission: "write"},
			[]string{org, repo}, github.KindTempTeamMember},
	} {
		e, err := github.ParseEdgeKey(key)
		if err != nil || e != want.e || e.Key() != key || e.EntitlementKind() != want.kind {
			t.Fatalf("%s: %+v %v", key, e, err)
		}
		if p, ok := github.DeriveParents(key); !ok || !slices.Equal(p, want.parents) || !slices.Equal(e.ParentKeys(), want.parents) {
			t.Fatalf("%s: parents %v %v", key, p, ok)
		}
	}
	if id, err := github.ParseOrgKey(org); err != nil || id != 1234 || github.OrgKey(1234) != org {
		t.Fatalf("org %d %v", id, err)
	}
	if o, r, err := github.ParseRepoKey(repo); err != nil || o != 1234 || r != 5678 || github.RepoKey(1234, 5678) != repo {
		t.Fatalf("repo %d %d %v", o, r, err)
	}
	if o, tm, err := github.ParseTeamKey(team); err != nil || o != 1234 || tm != 9 || github.TeamKey(1234, 9) != team {
		t.Fatalf("team %d %d %v", o, tm, err)
	}
	if s := github.TempTeamSlug(5678, "write"); s != "leasegate-tmp-5678-write" {
		t.Fatalf("slug %s", s)
	}
}

func TestKeysRejected(t *testing.T) {
	for _, k := range []string{
		"", org, repo, team, repo + "/collab/", repo + "/collab/0", repo + "/collab/042", repo + "/collab/-1",
		repo + "/collab/42/x", "github/acme/repo/5678/collab/42", "aws/1234/repo/5678/collab/42",
		repo + "/member/42", team + "/collab/42", repo + "/temp-team/admin/member/42", repo + "/temp-team/write/collab/42",
		org + "/repo/99999999999999999999/collab/42",
	} {
		if _, err := github.ParseEdgeKey(k); !errors.Is(err, github.ErrInvalidKey) {
			t.Errorf("ParseEdgeKey(%q) = %v", k, err)
		}
		if _, ok := github.DeriveParents(k); ok {
			t.Errorf("DeriveParents(%q) ok", k)
		}
	}
	for _, k := range []string{"", "github", "github/0", "github/x", repo} {
		if _, err := github.ParseOrgKey(k); !errors.Is(err, github.ErrInvalidKey) {
			t.Errorf("ParseOrgKey(%q) = %v", k, err)
		}
	}
}

func TestCheckEntitlement(t *testing.T) {
	c, _ := github.ParseEdgeKey(collab)
	m, _ := github.ParseEdgeKey(member)
	tt, _ := github.ParseEdgeKey(temp)
	ok := []struct {
		e   github.Edge
		ent domain.Entitlement
	}{
		{c, domain.Entitlement{Kind: github.KindCollaborator, Permission: "read"}},
		{c, domain.Entitlement{Kind: github.KindCollaborator, Permission: "maintain"}},
		{tt, domain.Entitlement{Kind: github.KindTempTeamMember, Permission: "write"}},
		{m, domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember,
			GitHub: &domain.GitHubEntitlement{Repos: []string{repo}}}},
	}
	for _, x := range ok {
		if err := github.CheckEntitlement(x.e, x.ent); err != nil {
			t.Errorf("%+v %+v: %v", x.e, x.ent, err)
		}
	}
	bad := []struct {
		e   github.Edge
		ent domain.Entitlement
	}{
		{c, domain.Entitlement{Kind: github.KindCollaborator, Permission: "admin"}},
		{c, domain.Entitlement{Kind: github.KindTeamMember, Permission: "read"}},
		{c, domain.Entitlement{Kind: github.KindCollaborator, Permission: "read", GitHub: &domain.GitHubEntitlement{Repos: []string{repo}}}},
		{c, domain.Entitlement{Kind: github.KindCollaborator, Permission: "read", EKS: &domain.EKSEntitlement{}}},
		{tt, domain.Entitlement{Kind: github.KindTempTeamMember, Permission: "read"}},
		{m, domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember}},
		{m, domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember, GitHub: &domain.GitHubEntitlement{Repos: []string{"github/1/repo/5"}}}},
		{m, domain.Entitlement{Kind: github.KindTeamMember, Permission: github.PermMember, GitHub: &domain.GitHubEntitlement{Repos: []string{repo, repo}}}},
		{m, domain.Entitlement{Kind: github.KindTeamMember, Permission: "write", GitHub: &domain.GitHubEntitlement{Repos: []string{repo}}}},
	}
	for _, x := range bad {
		if err := github.CheckEntitlement(x.e, x.ent); !errors.Is(err, github.ErrInvalidEntitlement) {
			t.Errorf("%+v %+v: %v", x.e, x.ent, err)
		}
	}
}

func TestOrgConfig(t *testing.T) {
	c := github.OrgConfig{AllowedPermissions: []string{"read", "write"}, RepoPermissions: map[string][]string{"5678": {"read"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.Allows(1, "write") || c.Allows(1, "maintain") || c.Allows(5678, "write") || !c.Allows(5678, "read") {
		t.Fatal("allows")
	}
	for name, b := range map[string]github.OrgConfig{
		"empty":     {},
		"admin":     {AllowedPermissions: []string{"admin"}},
		"dup":       {AllowedPermissions: []string{"read", "read"}},
		"bad repo":  {AllowedPermissions: []string{"read"}, RepoPermissions: map[string][]string{"x": {"read"}}},
		"bad perm":  {AllowedPermissions: []string{"read"}, RepoPermissions: map[string][]string{"5": {"owner"}}},
		"zero repo": {AllowedPermissions: []string{"read"}, RepoPermissions: map[string][]string{"0": {"read"}}},
	} {
		if err := b.Validate(); !errors.Is(err, github.ErrInvalidEntitlement) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The stub refuses every call permanently (deny by default).
func TestStubRefuses(t *testing.T) {
	var p github.Provider
	if _, err := p.Apply(t.Context(), providers.Operation{}); !errors.Is(err, providers.ErrPermanent) {
		t.Fatal(err)
	}
}
