package jobs

import (
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Every repo an existing team reaches is checked before a join: allowlisted at the team's permission and live tags
// present without the protect tag; absent tags or protect tag config fail closed.
func TestGitHubReachDenied(t *testing.T) {
	k, v := "topic:terraform", "true"
	row := db.GitHubOrgScopeRow{ProtectTagKey: &k, ProtectTagValue: &v}
	cfg := github.OrgConfig{AllowedPermissions: []string{"read", "write"}, RepoPermissions: map[string][]string{"7": {"read"}}}
	reach := `[{"repo_id":5,"permission":"write"},{"repo_id":7,"permission":"read"}]`
	tags := `{"5":{"owner":"platform"},"7":{}}`
	for _, tc := range []struct {
		name, reach, tags string
		row               db.GitHubOrgScopeRow
		want              domain.ReasonCode
	}{
		{"ok", reach, tags, row, ""},
		{"extra repo over its allowlist", `[{"repo_id":5,"permission":"write"},{"repo_id":7,"permission":"write"}]`, tags, row, domain.ReasonScopeConflict},
		{"extra repo admin", `[{"repo_id":5,"permission":"write"},{"repo_id":9,"permission":"admin"}]`, `{"5":{},"9":{}}`, row, domain.ReasonScopeConflict},
		{"extra repo protected", reach, `{"5":{},"7":{"topic:terraform":"true"}}`, row, domain.ReasonProtectedTerraform},
		{"protect tag other value", reach, `{"5":{},"7":{"topic:terraform":"false"}}`, row, ""},
		{"tags missing for one repo", reach, `{"5":{}}`, row, domain.ReasonOwnershipUnknown},
		{"tags attribute absent", reach, "", row, domain.ReasonOwnershipUnknown},
		{"no protect tag config", reach, tags, db.GitHubOrgScopeRow{}, domain.ReasonOwnershipUnknown},
		{"malformed reach", "nope", tags, row, domain.ReasonScopeConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := providers.ObservedState{Attributes: map[string]string{github.AttrTeamRepos: tc.reach}}
			if tc.tags != "" {
				obs.Attributes[github.AttrTeamRepoTags] = tc.tags
			}
			if got := githubReachDenied(cfg, tc.row, obs); got != tc.want {
				t.Fatalf("%q, want %q", got, tc.want)
			}
		})
	}
}
