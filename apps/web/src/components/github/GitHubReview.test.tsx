import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { GitHubReview } from "./GitHubReview";
import { RequestDetail } from "../iam/RequestDetail";
import { githubReview } from "./fixtures";
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
it("shows requested repos first and extra access conspicuously", () => {
  render(<GitHubReview review={githubReview} />);
  expect(screen.getByRole("alert")).toHaveTextContent("This team also grants access to acme/other (read)");
  expect(within(screen.getByRole("alert")).queryByText(/acme\/app/)).not.toBeInTheDocument();
  expect(screen.getAllByRole("list")[0]).toHaveTextContent("acme/app (write)");
  expect(screen.getByText("EFFECTIVE_ACCESS_EXISTS: already granted")).toBeInTheDocument();
  expect(screen.getByText(/grant stays INVITED, not active/)).toBeInTheDocument();
  expect(screen.getByText(/leasegate-temp/)).toBeInTheDocument();
});
it("requires the GitHub review acknowledgment and sends its digest", async () => {
  const f = stub({ "GET /api/v1/requests/r1": json(200, { id: "r1", version: 3, status: "PENDING_APPROVAL", provider: "github", edge_key: "e", reason: "why", entitlement: { kind: "github_team_member", permission: "member" }, github_review: githubReview }), "POST /api/v1/requests/r1/approve": json(202, {}) });
  render(<RequestDetail id="r1" csrf="tok" canApprove onBack={() => {}} />);
  const approve = await screen.findByRole("button", { name: "Approve" });
  expect(approve).toBeDisabled();
  expect(screen.getByRole("region", { name: "GitHub review" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("checkbox")); fireEvent.click(approve);
  await waitFor(() => expect(posted(f, "POST /api/v1/requests/r1/approve")!.body).toEqual({ version: 3, acknowledged_review_digest: "gh-digest" }));
});
