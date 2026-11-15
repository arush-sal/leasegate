import type { Schemas } from "@/api/client";

export const repo: Schemas["GitHubRepo"] = {
  repo_key: "github/10/repo/20", repo_id: 20, full_name: "acme/app", allowed_permissions: ["read", "write"],
};
export const org: Schemas["GitHubOrg"] = {
  scope_id: "s1", org_key: "github/10", org_id: 10, login: "acme", github_user_id: 42, org_member: true,
  config: { allowed_permissions: ["read", "write"], allow_outside_collaborators: true, allow_temp_teams: true },
  repos: [repo, { ...repo, repo_key: "github/10/repo/21", repo_id: 21, full_name: "acme/other" }],
  teams: [{ team_key: "github/10/team/30", team_id: 30, slug: "developers", idp_synced: false,
    computed_repos: [{ repo_key: repo.repo_key, full_name: repo.full_name, permission: "write" }] },
    { team_key: "github/10/team/31", team_id: 31, slug: "synced", idp_synced: true, computed_repos: [] }],
};
export const githubReview: Schemas["GitHubReview"] = {
  kind: "github_team_member", org_key: org.org_key, org_login: org.login, user_id: 42, permission: "member",
  requested_repos: [{ repo_key: repo.repo_key, full_name: repo.full_name, permission: "write" }],
  computed_scope: [{ repo_key: repo.repo_key, full_name: repo.full_name, permission: "write" },
    { repo_key: "github/10/repo/21", full_name: "acme/other", permission: "read" }],
  invitation_expected: true, temp_team_slug: "leasegate-temp", requires_ack: true, digest: "gh-digest",
  warnings: [{ code: "TEAM_EXTRA_REPOS", detail: "broader access" }, { code: "EFFECTIVE_ACCESS_EXISTS", detail: "already granted" }],
};
export const scope: Schemas["ProviderScope"] = {
  id: "s1", provider: "github", scope_key: org.org_key, status: "pending", external_id: "900", allowed_catalogs: [], created_at: "",
};
export const drift: Schemas["DriftEvent"] = {
  id: "d1", provider: "github", edge_key: "github/10/team/30/member/42", kind: "GITHUB_TEAM_SCOPE_CHANGED",
  first_observed_at: "2026-11-15T00:00:00Z", last_observed_at: "2026-11-16T00:00:00Z", review_status: "OPEN",
};
