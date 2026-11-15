import { expect, it } from "vitest";
import { collaborator, teamMember, tempTeamMember } from "./keys";
import { org, repo } from "./fixtures";

it("builds immutable numeric keys and entitlements for all modes", () => {
  expect(collaborator(repo, 42, "write")).toEqual({ edge_key: "github/10/repo/20/collab/42", entitlement: { kind: "repository_collaborator", permission: "write" } });
  expect(teamMember(org.teams[0], 42, [repo.repo_key])).toEqual({ edge_key: "github/10/team/30/member/42", entitlement: { kind: "github_team_member", permission: "member", github: { repos: [repo.repo_key] } } });
  expect(tempTeamMember(repo, 42, "read")).toEqual({ edge_key: "github/10/repo/20/temp-team/read/member/42", entitlement: { kind: "github_temp_team_member", permission: "read" } });
});
it("rejects empty and oversized requested team repo sets", () => {
  expect(() => teamMember(org.teams[0], 42, [])).toThrow();
  expect(() => teamMember(org.teams[0], 42, Array(26).fill(repo.repo_key))).toThrow();
});
