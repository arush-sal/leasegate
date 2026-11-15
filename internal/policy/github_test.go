package policy_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

func TestGitHubKindsAndHardChecks(t *testing.T) {
	store := safeStore()
	org, repo := "github/1234", "github/1234/repo/5678"
	store.evidence[org] = ev(guard.ConfirmedNonTerraform, time.Hour)
	store.evidence[repo] = ev(guard.ConfirmedNonTerraform, time.Hour)
	team := "github/1234/team/9"
	store.evidence[team] = ev(guard.ConfirmedNonTerraform, time.Hour)
	for _, tc := range []struct {
		kind, perm, key string
		detail          *domain.GitHubEntitlement
		want            error
	}{
		{"repository_collaborator", "read", repo + "/collab/42", nil, nil},
		{"repository_collaborator", "maintain", repo + "/collab/42", nil, policy.ErrPolicyDenied},
		{"github_temp_team_member", "write", repo + "/temp-team/write/member/42", nil, nil},
		{"github_team_member", "member", team + "/member/42", &domain.GitHubEntitlement{Repos: []string{repo}}, nil},
		{"wrong_kind", "read", repo + "/collab/42", nil, policy.ErrInvalidRequest},
		{"github_team_member", "member", team + "/member/42", nil, policy.ErrInvalidRequest},
	} {
		t.Run(tc.kind+tc.perm, func(t *testing.T) {
			parents := []string{org, repo}
			if tc.kind == "github_team_member" {
				parents = []string{org, team}
			}
			store.parents[tc.key] = parents
			store.evidence[tc.key] = ev(guard.ConfirmedNonTerraform, time.Hour)
			a := authorizer(t, load(t, policies.Bundle), store)
			d, err := a.Authorize(context.Background(), requester, policy.Request{Action: policy.ActionRequestCreate, Provider: "github", ResourceKeys: parents, EdgeKey: tc.key,
				Entitlement: policy.Entitlement{Kind: tc.kind, Permission: tc.perm, GitHub: tc.detail}, DurationSeconds: 3600, Reason: "debug"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("%v want %v (%v)", err, tc.want, d.Reasons)
			}
		})
	}
}
