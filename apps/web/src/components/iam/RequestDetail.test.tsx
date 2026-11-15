import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { RequestDetail } from "./RequestDetail";
import { review } from "./fixtures";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const req = (iam_review: unknown = review) => ({
  id: "r1", version: 4, status: "PENDING_APPROVAL", provider: "aws", edge_key: "e", reason: "debug", iam_review,
  entitlement: { kind: "iam_user_policy", permission: "attach" },
});

it("approve is disabled until the acknowledgment is ticked, then sends the digest", async () => {
  const f = stub({ "GET /api/v1/requests/r1": json(200, req()), "POST /api/v1/requests/r1/approve": json(202, { operation_id: "o", status_url: "/x", status: "APPROVED" }) });
  render(<RequestDetail id="r1" csrf="tok" canApprove onBack={() => {}} />);
  const approve = await screen.findByRole("button", { name: /^approve/i });
  expect(approve).toBeDisabled();
  fireEvent.click(screen.getByRole("checkbox", { name: /i have reviewed/i }));
  expect(approve).toBeEnabled();
  fireEvent.click(approve);
  await waitFor(() => expect(posted(f, "POST /api/v1/requests/r1/approve")).toBeDefined());
  expect(posted(f, "POST /api/v1/requests/r1/approve")!.body).toEqual({ version: 4, acknowledged_review_digest: "dig-1" });
});

it("no acknowledgment is offered or sent when requires_ack is false", async () => {
  const f = stub({ "GET /api/v1/requests/r1": json(200, req({ ...review, requires_ack: false })), "POST /api/v1/requests/r1/approve": json(202, { operation_id: "o", status_url: "/x", status: "APPROVED" }) });
  render(<RequestDetail id="r1" csrf="tok" canApprove onBack={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: /^approve/i }));
  await waitFor(() => expect(posted(f, "POST /api/v1/requests/r1/approve")).toBeDefined());
  expect(posted(f, "POST /api/v1/requests/r1/approve")!.body).toEqual({ version: 4 });
});

it("409 BROADER_SCOPE_REQUIRES_ACK shows the message and reloads the review", async () => {
  const f = stub({
    "GET /api/v1/requests/r1": json(200, req()),
    "POST /api/v1/requests/r1/approve": json(409, { code: "BROADER_SCOPE_REQUIRES_ACK", message: "review changed" }),
  });
  render(<RequestDetail id="r1" csrf="tok" canApprove onBack={() => {}} />);
  fireEvent.click(await screen.findByRole("checkbox", { name: /i have reviewed/i }));
  fireEvent.click(screen.getByRole("button", { name: /^approve/i }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/review changed/);
  await waitFor(() => expect(f.mock.calls.filter(([u]) => u === "/api/v1/requests/r1").length).toBe(2));
  expect(screen.getByRole("checkbox", { name: /i have reviewed/i })).not.toBeChecked();
});

it("non-approvers see the review but no decision buttons", async () => {
  stub({ "GET /api/v1/requests/r1": json(200, req()) });
  render(<RequestDetail id="r1" csrf="tok" canApprove={false} onBack={() => {}} />);
  await screen.findByText("ATTACH_USER_POLICY");
  expect(screen.queryByRole("button", { name: /^approve/i })).not.toBeInTheDocument();
});

it("reject requires a reason", async () => {
  const f = stub({ "GET /api/v1/requests/r1": json(200, req()), "POST /api/v1/requests/r1/reject": json(202, { operation_id: "o", status_url: "/x", status: "REJECTED" }) });
  render(<RequestDetail id="r1" csrf="tok" canApprove onBack={() => {}} />);
  const reject = await screen.findByRole("button", { name: /^reject/i });
  expect(reject).toBeDisabled();
  fireEvent.change(screen.getByLabelText(/rejection reason/i), { target: { value: "too broad" } });
  fireEvent.click(reject);
  await waitFor(() => expect(posted(f, "POST /api/v1/requests/r1/reject")!.body).toEqual({ version: 4, reason: "too broad" }));
});
