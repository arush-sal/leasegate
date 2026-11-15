import type { Schemas } from "@/api/client";

type Edge = Pick<Schemas["CreateRequest"], "edge_key" | "entitlement">;
export const collaborator = (repo: Schemas["GitHubRepo"], user: number, permission: Schemas["GitHubPermission"]): Edge => ({
  edge_key: `${repo.repo_key}/collab/${user}`, entitlement: { kind: "repository_collaborator", permission },
});
export function teamMember(team: Schemas["GitHubTeam"], user: number, repos: string[]): Edge {
  if (repos.length < 1 || repos.length > 25) throw new Error("Select 1 to 25 requested repos");
  return { edge_key: `${team.team_key}/member/${user}`, entitlement: { kind: "github_team_member", permission: "member", github: { repos: [...repos] } } };
}
export const tempTeamMember = (repo: Schemas["GitHubRepo"], user: number, permission: Schemas["GitHubPermission"]): Edge => ({
  edge_key: `${repo.repo_key}/temp-team/${permission}/member/${user}`, entitlement: { kind: "github_temp_team_member", permission },
});
