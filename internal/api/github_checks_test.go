package api

import (
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers/github"
)

func TestGitHubHardChecks(t *testing.T) {
	e, _ := github.ParseEdgeKey("github/1/repo/2/collab/42")
	cfg := github.OrgConfig{AllowedPermissions: []string{"read"}}
	ent := domain.Entitlement{Kind: github.KindCollaborator, Permission: "read"}
	for _, tc := range []struct {
		name   string
		change func(*githubEvidence)
		want   bool
	}{
		{"member", func(*githubEvidence) {}, true},
		{"mapping mismatch", func(f *githubEvidence) { f.principal = "43" }, false},
		{"missing repo", func(f *githubEvidence) { delete(f.resources, github.RepoKey(1, 2)) }, false},
		{"outside disabled", func(f *githubEvidence) { f.orgMeta[github.MetaMemberIDs] = `[]` }, false},
		{"outside enabled", func(f *githubEvidence) {
			f.orgMeta[github.MetaMemberIDs] = `[]`
			f.config.AllowOutsideCollaborators = true
		}, true},
		{"malformed members", func(f *githubEvidence) { f.orgMeta[github.MetaMemberIDs] = `broken` }, false},
		{"permission disabled", func(f *githubEvidence) { f.config.AllowedPermissions = []string{"write"} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := githubEvidence{edge: e, config: cfg, principal: "42", orgMeta: map[string]string{github.MetaMemberIDs: `[42]`}, resources: map[string]githubResource{github.RepoKey(1, 2): {}}}
			tc.change(&f)
			_, err := buildGitHubReview(f, ent)
			if (err == nil) != tc.want {
				t.Fatalf("err=%v want pass=%v", err, tc.want)
			}
		})
	}
}

func TestGitHubTeamReview(t *testing.T) {
	e, _ := github.ParseEdgeKey("github/1/team/3/member/42")
	f := githubEvidence{edge: e, config: github.OrgConfig{AllowedPermissions: []string{"read", "write"}}, principal: "42",
		orgMeta: map[string]string{github.MetaMemberIDs: `[42]`}, resources: map[string]githubResource{
			"github/1/repo/2": {}, "github/1/repo/4": {},
			"github/1/team/3": {meta: map[string]string{github.MetaIDPSynced: "false", github.MetaComputedRepos: `[{"repo_id":4,"permission":"write"},{"repo_id":2,"permission":"read"}]`}},
		}}
	ent := domain.Entitlement{Kind: github.KindTeamMember, Permission: "member", GitHub: &domain.GitHubEntitlement{Repos: []string{"github/1/repo/2"}}}
	rv, err := buildGitHubReview(f, ent)
	if err != nil || !rv.RequiresAck || len(rv.ComputedScope) != 2 || rv.Digest == "" {
		t.Fatalf("%+v %v", rv, err)
	}
	again, err := buildGitHubReview(f, ent)
	if err != nil || rv.Digest != again.Digest {
		t.Fatal("unstable digest")
	}
	// Codex P4 H1: the approval binds the complete discovered team scope.
	if rv.TeamScopeDigest != github.TeamScopeDigest(f.resources["github/1/team/3"].meta[github.MetaComputedRepos]) {
		t.Fatalf("team scope digest %q", rv.TeamScopeDigest)
	}
	// Codex P4 H7: a broker temp team is never requested as an ordinary team.
	f.resources["github/1/team/3"].meta[github.MetaBrokerCreated] = "true"
	if _, err := buildGitHubReview(f, ent); err == nil {
		t.Fatal("broker temp team accepted as an ordinary team")
	}
	f.resources["github/1/team/3"].meta[github.MetaBrokerCreated] = "false"
	f.resources["github/1/team/3"].meta[github.MetaIDPSynced] = "true"
	if _, err := buildGitHubReview(f, ent); err == nil {
		t.Fatal("IdP synced team accepted")
	}
}

func TestGitHubReviewWarningsAndTempChecks(t *testing.T) {
	collaborator, _ := github.ParseEdgeKey("github/1/repo/2/collab/42")
	temp, _ := github.ParseEdgeKey("github/1/repo/2/temp-team/read/member/42")
	for _, tc := range []struct {
		name          string
		edge          github.Edge
		meta          map[string]string
		outside, temp bool
		wantError     bool
		warnings      []string
	}{
		{name: "pending outside invitation", edge: collaborator, meta: map[string]string{github.MetaMemberIDs: `[]`}, outside: true, warnings: []string{"OUTSIDE_COLLABORATOR_INVITATION", "PENDING_INVITATION_EXISTS"}},
		{name: "unknown membership outside enabled", edge: collaborator, meta: map[string]string{}, outside: true, warnings: []string{"ORG_MEMBERSHIP_UNVERIFIED", "OUTSIDE_COLLABORATOR_INVITATION"}},
		{name: "temp disabled", edge: temp, meta: map[string]string{github.MetaMemberIDs: `[42]`}, wantError: true},
		{name: "temp enabled", edge: temp, meta: map[string]string{github.MetaMemberIDs: `[42]`}, temp: true, warnings: []string{"TEMP_TEAM_CREATION"}},
		{name: "temp outside even with outside enabled", edge: temp, meta: map[string]string{github.MetaMemberIDs: `[]`}, outside: true, temp: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := githubEvidence{edge: tc.edge, principal: "42", orgMeta: tc.meta, config: github.OrgConfig{AllowedPermissions: []string{"read"}, AllowOutsideCollaborators: tc.outside, AllowTempTeams: tc.temp}, resources: map[string]githubResource{"github/1/repo/2": {meta: map[string]string{github.MetaPendingInvitees: `[42]`}}}}
			rv, err := buildGitHubReview(f, domain.Entitlement{Kind: tc.edge.EntitlementKind(), Permission: "read"})
			if (err != nil) != tc.wantError {
				t.Fatalf("err=%v", err)
			}
			if tc.wantError {
				return
			}
			if rv.RequiresAck {
				t.Fatal("informational warnings require acknowledgment")
			}
			for _, code := range tc.warnings {
				found := false
				for _, w := range rv.Warnings {
					if w.Code == code {
						found = true
					}
				}
				if !found {
					t.Errorf("missing warning %s: %+v", code, rv)
				}
			}
		})
	}
}

func TestGitHubEffectiveAccessThroughTeam(t *testing.T) {
	edge, _ := github.ParseEdgeKey("github/1/repo/2/collab/42")
	f := githubEvidence{edge: edge, principal: "42", orgMeta: map[string]string{github.MetaMemberIDs: `[42]`}, config: github.OrgConfig{AllowedPermissions: []string{"read"}}, resources: map[string]githubResource{
		"github/1/repo/2":           {},
		"github/1/team/3":           {meta: map[string]string{github.MetaComputedRepos: `[{"repo_id":2,"permission":"write"}]`}},
		"github/1/team/3/member/42": {meta: map[string]string{github.MetaTeamMemberState: "active"}},
	}}
	rv, err := buildGitHubReview(f, domain.Entitlement{Kind: github.KindCollaborator, Permission: "read"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range rv.Warnings {
		if w.Code == "EFFECTIVE_ACCESS_EXISTS" {
			found = true
		}
	}
	if !found {
		t.Fatal("effective access through a team was not disclosed")
	}
}

func TestGitHubTempTeamRejectsDiscoveredSyncedTeam(t *testing.T) {
	edge, _ := github.ParseEdgeKey("github/1/repo/2/temp-team/read/member/42")
	f := githubEvidence{edge: edge, principal: "42", orgMeta: map[string]string{github.MetaMemberIDs: `[42]`}, config: github.OrgConfig{AllowedPermissions: []string{"read"}, AllowTempTeams: true}, resources: map[string]githubResource{
		"github/1/repo/2": {},
		"github/1/team/3": {meta: map[string]string{github.MetaTeamSlug: github.TempTeamSlug(2, "read"), github.MetaIDPSynced: "true"}},
	}}
	if _, err := buildGitHubReview(f, domain.Entitlement{Kind: github.KindTempTeamMember, Permission: "read"}); err == nil {
		t.Fatal("IdP synced temporary team accepted")
	}
}
