import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { GitHubRequestForm } from "./GitHubRequestForm";
import { org, repo } from "./fixtures";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const selectOrg = async () => fireEvent.change(await screen.findByLabelText("Organization"), { target: { value: org.org_key } });
it.each(["Direct collaborator", "Existing team", "Temporary team"])("submits %s with numeric identity and CSRF", async (mode) => {
  const f = stub({ "GET /api/v1/github/orgs": json(200, { items: [org] }), "POST /api/v1/requests": json(202, { request_id: "r1" }) });
  const done = vi.fn();
  render(<GitHubRequestForm csrf="tok" onDone={done} />);
  await selectOrg();
  fireEvent.click(screen.getByRole("radio", { name: mode }));
  if (mode === "Existing team") {
    fireEvent.change(screen.getByLabelText("Team"), { target: { value: org.teams[0].team_key } });
    expect(screen.getByRole("option", { name: /IdP-synced, never modified/ })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "acme/other" }));
  } else {
    fireEvent.change(screen.getByLabelText("Repository"), { target: { value: repo.repo_key } });
    fireEvent.change(screen.getByLabelText("Permission"), { target: { value: "write" } });
  }
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "debug" } });
  fireEvent.click(screen.getByRole("button", { name: "Submit request" }));
  await waitFor(() => expect(done).toHaveBeenCalledWith("r1"));
  expect(posted(f, "POST /api/v1/requests")!.body).toEqual({ provider: "github", reason: "debug",
    edge_key: mode === "Existing team" ? "github/10/team/30/member/42" : mode === "Temporary team" ? "github/10/repo/20/temp-team/write/member/42" : "github/10/repo/20/collab/42",
    entitlement: mode === "Existing team" ? { kind: "github_team_member", permission: "member", github: { repos: ["github/10/repo/21"] } } : { kind: mode === "Temporary team" ? "github_temp_team_member" : "repository_collaborator", permission: "write" },
  });
  expect(posted(f, "POST /api/v1/requests")!.headers.headers["X-CSRF-Token"]).toBe("tok");
});
it("requires linking and hides disallowed temporary teams", async () => {
  stub({ "GET /api/v1/github/orgs": json(200, { items: [{ ...org, github_user_id: null, config: { ...org.config, allow_temp_teams: false } }] }) });
  render(<GitHubRequestForm csrf="t" onDone={() => {}} />); await selectOrg();
  expect(screen.getByText("Link your GitHub account first")).toBeInTheDocument();
  expect(screen.queryByRole("radio", { name: "Temporary team" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Submit request" })).toBeDisabled();
});
it("warns outsiders about invitations and blocks team membership", async () => {
  stub({ "GET /api/v1/github/orgs": json(200, { items: [{ ...org, org_member: false }] }) });
  render(<GitHubRequestForm csrf="t" onDone={() => {}} />); await selectOrg();
  expect(screen.getByText(/You are not an org member: an invitation/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("radio", { name: "Existing team" }));
  expect(screen.getByText("Org membership required; LeaseGate never sends org invitations")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Submit request" })).toBeDisabled();
});
it("limits requested repos to 25 and resets selection on org changes", async () => {
  const repos = Array.from({ length: 26 }, (_, i) => ({ ...repo, repo_key: `github/10/repo/${i}`, full_name: `acme/r${i}` }));
  stub({ "GET /api/v1/github/orgs": json(200, { items: [{ ...org, repos }] }) });
  render(<GitHubRequestForm csrf="t" onDone={() => {}} />); await selectOrg();
  fireEvent.click(screen.getByRole("radio", { name: "Existing team" }));
  fireEvent.change(screen.getByLabelText("Team"), { target: { value: org.teams[0].team_key } });
  for (let i = 0; i < 25; i++) fireEvent.click(screen.getByRole("checkbox", { name: `acme/r${i}` }));
  expect(screen.getByRole("checkbox", { name: "acme/r25" })).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Organization"), { target: { value: "" } });
  expect(screen.getByRole("button", { name: "Submit request" })).toBeDisabled();
});
it("shows API codes on submission errors", async () => {
  stub({ "GET /api/v1/github/orgs": json(200, { items: [org] }), "POST /api/v1/requests": json(501, { code: "NOT_IMPLEMENTED", message: "stub" }) });
  render(<GitHubRequestForm csrf="t" onDone={() => {}} />); await selectOrg();
  fireEvent.change(screen.getByLabelText("Repository"), { target: { value: repo.repo_key } });
  fireEvent.change(screen.getByLabelText("Permission"), { target: { value: "read" } });
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "why" } });
  fireEvent.click(screen.getByRole("button", { name: "Submit request" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("This feature is not available yet.");
});
