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

const mock = { id: "r1", version: 2, provider: "mock", status: "PENDING_APPROVAL", duration_seconds: 21600, reason: "debug", edge_key: "mock/logs", entitlement: { kind: "read", permission: "read" }, created_at: "2026-11-16T10:00:00Z", source_channel: "web" };

it.each([
  ["REJECTED", { approval: { decision: "REJECT", rejection_reason: "Too broad" } }, /Rejected: Too broad/],
  ["BLOCKED", { status_reason: "EXTERNAL_PREREQUISITE" }, /external prerequisite.*organization membership/i],
  ["TIMED_OUT", {}, /approval deadline passed/i],
])("request detail explains %s", async (status, extra, text) => {
  stub({ "GET /api/v1/requests/r1": json(200, { ...mock, status, ...extra }) });
  render(<RequestDetail id="r1" csrf="c" canApprove={false} onBack={() => {}} />);
  expect(await screen.findByText(text)).toBeInTheDocument();
});

it("pending cancellation sends version and reports submission", async () => {
  const f = stub({ "GET /api/v1/requests/r1": json(200, mock), "POST /api/v1/requests/r1/cancel": json(202, {}) });
  render(<RequestDetail id="r1" csrf="c" canApprove={false} canCancel onBack={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: "Cancel request" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Cancellation submitted");
  expect(posted(f, "POST /api/v1/requests/r1/cancel")!.body).toEqual({ version: 2 });
});

it("approval deadline counts down and, once passed, disables decisions", async () => {
  stub({ "GET /api/v1/requests/r1": json(200, { ...mock, approval_expires_at: new Date(Date.now() - 1000).toISOString() }) });
  render(<RequestDetail id="r1" csrf="c" canApprove onBack={() => {}} />);
  expect(await screen.findByText("Deadline passed")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Approve" })).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Rejection reason"), { target: { value: "no" } });
  expect(screen.getByRole("button", { name: "Reject" })).toBeDisabled();
});

it("approval duration rejects an increase and sends a shorter integer", async () => {
  const f = stub({ "GET /api/v1/requests/r1": json(200, mock), "POST /api/v1/requests/r1/approve": json(202, {}) });
  render(<RequestDetail id="r1" csrf="c" canApprove onBack={() => {}} />);
  const input = await screen.findByLabelText("Approved duration");
  fireEvent.change(input, { target: { value: "7" } });
  expect(screen.getByRole("button", { name: "Approve" })).toBeDisabled();
  expect(input).toHaveAttribute("aria-invalid", "true");
  fireEvent.change(input, { target: { value: "1" } });
  expect(screen.getByText(/Grants 1h/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(posted(f, "POST /api/v1/requests/r1/approve")!.body).toEqual({ version: 2, approved_duration_seconds: 3600 }));
  expect(await screen.findByRole("status")).toHaveTextContent("Approval submitted");
});

it.each([[false, false], [true, true]])("own pending request: self_approver %s sees Approve %s", async (self, shown) => {
  stub({ "GET /api/v1/requests/r1": json(200, { ...mock, requester_id: "me" }) });
  render(<RequestDetail id="r1" csrf="c" canApprove canSelfApprove={self} viewerId="me" onBack={() => {}} />);
  await screen.findByRole("region", { name: "Request detail" });
  expect(screen.queryByRole("button", { name: "Approve" })).toBe(shown ? screen.getByRole("button", { name: "Approve" }) : null);
  expect(screen.queryByRole("button", { name: "Reject" })).toBe(shown ? screen.getByRole("button", { name: "Reject" }) : null);
  expect(screen.queryByText(/You can't approve your own request/)).toBe(shown ? null : screen.getByText(/You can't approve your own request/));
  expect(screen.getByRole("button", { name: "Cancel request" })).toBeInTheDocument();
  expect(screen.getByText("You")).toBeInTheDocument();
});

it("shows a diff preview for requests without a provider review and a derived activity timeline", async () => {
  stub({ "GET /api/v1/requests/r1": json(200, mock) });
  render(<RequestDetail id="r1" csrf="c" canApprove={false} onBack={() => {}} />);
  expect(await screen.findByRole("region", { name: "Change preview" })).toHaveTextContent("read/read on mock/logs");
  expect(screen.getByRole("list", { name: "Activity" })).toHaveTextContent(/Submitted.*Awaiting approver/);
});

it("admins see the audit trail as the activity timeline", async () => {
  const f = stub({
    "GET /api/v1/requests/r1": json(200, mock),
    "GET /api/v1/audit": json(200, { items: [{ id: "a1", seq: 1, action: "request.created", reason: "debug", actor_kind: "user", occurred_at: "2026-11-16T10:00:00Z" }] }),
  });
  render(<RequestDetail id="r1" csrf="c" canApprove onBack={() => {}} showAudit />);
  expect(await screen.findByText("Request created")).toBeInTheDocument();
  expect(f.mock.calls.some(([u]) => u.includes("entity_type=request") && u.includes("entity_id=r1"))).toBe(true);
});

it.each([true, false])('displays identity emails when available: %s', async emails => {
  stub({ 'GET /api/v1/requests/r1': json(200, { ...mock,
    requester_id: '12345678-1234-1234', beneficiary_id: '87654321-1234-1234',
    requester_email: emails ? 'requester@example.com' : undefined,
    beneficiary_email: emails ? 'beneficiary@example.com' : undefined,
    approval: { approver_id: '11223344-1234-1234', approver_email: emails ? 'approver@example.com' : undefined },
  }) });
  render(<RequestDetail id="r1" csrf="c" canApprove={false} onBack={() => {}} />);
  expect(await screen.findByText(emails ? 'requester@example.com' : '12345678...')).toBeInTheDocument();
  expect(screen.getByText(emails ? 'beneficiary@example.com' : '87654321...')).toBeInTheDocument();
  expect(screen.getByText(emails ? 'approver@example.com' : '11223344...')).toBeInTheDocument();
});

it("shows who may approve", async () => {
  stub({ "GET /api/v1/requests/r1": json(200, { ...mock, required_approvers: ["group:approvers@example.com", "user:sub-1"] }) });
  render(<RequestDetail id="r1" csrf="c" canApprove={false} onBack={() => {}} />);
  expect(await screen.findByText("Approvers")).toBeInTheDocument();
  expect(screen.getByText("approvers@example.com, user:sub-1")).toBeInTheDocument();
});
