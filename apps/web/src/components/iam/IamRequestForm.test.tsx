import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Me } from "@/api/client";
import { json, posted, stub } from "@/testkit";
import { IamRequestForm } from "./IamRequestForm";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const me = (mappings: Me["identity_mappings"]): Me =>
  ({ identity_id: "i", issuer: "x", subject: "s", email: "a@e.com", roles: ["requester"], groups: [], groups_verified_at: "", csrf_token: "tok", enabled_providers: ["aws"], catalog_available: false, linkable: { github: false, slack: false }, identity_mappings: mappings }) as Me;
const mapped = me([{ provider: "aws", principal_key: "aws/111122223333/iam/user/alice", status: "active" }]);

const group = {
  id: "g1", provider: "aws", key: "aws/111122223333/iam/group/dev", kind: "resource", resource_type: "group", name: "dev", parent_keys: [], eligibility: "ELIGIBLE",
  request_edge_key: "group-member/dev/alice", request_entitlement: { kind: "iam_group_member", permission: "member" },
};

it("unmapped users get the no-mapping state and no form", () => {
  stub({});
  render(<IamRequestForm me={me([])} onDone={() => {}} />);
  expect(screen.getByText(/no active aws identity mapping/i)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /submit/i })).not.toBeInTheDocument();
});

it("group picker uses server-provided edge key and entitlement", async () => {
  const f = stub({
    "GET /api/v1/resources": json(200, { items: [group], next_cursor: null }),
    "POST /api/v1/requests": json(202, { operation_id: "o", request_id: "r9", status_url: "/x", status: "PENDING_APPROVAL" }),
  });
  const done = vi.fn();
  render(<IamRequestForm me={mapped} onDone={done} />);
  fireEvent.click(screen.getByRole("tab", { name: /existing group/i }));
  fireEvent.click(await screen.findByRole("radio", { name: /dev/ }));
  fireEvent.change(screen.getByLabelText(/reason/i), { target: { value: "need it" } });
  fireEvent.click(screen.getByRole("button", { name: /submit/i }));
  await waitFor(() => expect(done).toHaveBeenCalledWith("r9"));
  expect(posted(f, "POST /api/v1/requests")!.body).toEqual({
    provider: "aws", edge_key: "group-member/dev/alice", entitlement: { kind: "iam_group_member", permission: "member" }, reason: "need it",
  });
  expect(f.mock.calls.some(([u]) => String(u).includes("eligibility=ELIGIBLE") && String(u).includes("resource_type=group"))).toBe(true);
});

it("custom policy: guided builder fills JSON, analysis shows warnings, submit uses analysis edge_key", async () => {
  const f = stub({
    "GET /api/v1/iam/policy-analysis": json(200, {
      edge_key: "user-custom-policy/alice/abc",
      analysis: { analyzer_version: "1", document_hash: "h", services: [], resources: [], requires_ack: true, digest: "d", warnings: [{ code: "WILDCARD_RESOURCE", statement: 0, detail: "any resource" }] },
      simulator_warnings: [{ code: "SIMULATOR_UNAVAILABLE", statement: -1, detail: "no simulator" }],
    }),
    "POST /api/v1/requests": json(202, { operation_id: "o", request_id: "r9", status_url: "/x", status: "PENDING_APPROVAL" }),
  });
  const done = vi.fn();
  render(<IamRequestForm me={mapped} onDone={done} />);
  fireEvent.click(screen.getByRole("tab", { name: /custom policy/i }));
  fireEvent.change(screen.getByLabelText(/service/i), { target: { value: "s3" } });
  fireEvent.change(screen.getByLabelText(/^actions/i), { target: { value: "GetObject, ListBucket" } });
  fireEvent.change(screen.getByLabelText(/resource arns/i), { target: { value: "arn:aws:s3:::b/*" } });
  fireEvent.click(screen.getByRole("button", { name: /build json/i }));
  const doc = JSON.parse((screen.getByLabelText(/policy json/i) as HTMLTextAreaElement).value);
  expect(doc.Statement[0]).toEqual({ Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: ["arn:aws:s3:::b/*"] });
  fireEvent.click(screen.getByRole("button", { name: /analyze/i }));
  expect(await screen.findByText(/WILDCARD_RESOURCE/)).toBeInTheDocument();
  expect(screen.getByText(/SIMULATOR_UNAVAILABLE/)).toBeInTheDocument();
  expect(String(f.mock.calls.find(([u]) => String(u).includes("policy-analysis"))![0])).toContain("account_id=111122223333");
  fireEvent.change(screen.getByLabelText(/reason/i), { target: { value: "r" } });
  fireEvent.click(screen.getByRole("button", { name: /submit/i }));
  await waitFor(() => expect(done).toHaveBeenCalled());
  const b = posted(f, "POST /api/v1/requests")!.body;
  expect(b.edge_key).toBe("user-custom-policy/alice/abc");
  expect(b.entitlement.kind).toBe("iam_custom_policy");
  expect(b.entitlement.iam.requested_actions).toEqual(["s3:GetObject", "s3:ListBucket"]);
  expect(b.entitlement.iam.requested_resources).toEqual(["arn:aws:s3:::b/*"]);
});

it("custom submit stays disabled until the current document is analyzed", () => {
  stub({});
  render(<IamRequestForm me={mapped} onDone={() => {}} />);
  fireEvent.click(screen.getByRole("tab", { name: /custom policy/i }));
  fireEvent.change(screen.getByLabelText(/policy json/i), { target: { value: "{}" } });
  expect(screen.getByRole("button", { name: /submit/i })).toBeDisabled();
});

it("submits a chosen duration and hides backend message text on errors", async () => {
  const f = stub({ "GET /api/v1/catalog": json(200, { items: [{ id: 't', title: 'Read logs', request_edge_key: 'edge', entitlement: { kind: 'read', permission: 'read' } }] }), "POST /api/v1/requests": json(403, { code: 'FORBIDDEN', message: 'private backend detail' }) });
  render(<IamRequestForm me={mapped} onDone={() => {}} />);
  fireEvent.click(await screen.findByRole('radio', { name: 'Read logs' }));
  fireEvent.click(screen.getByRole('button', { name: '1h' }));
  fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'debug' } });
  fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('FORBIDDEN: You do not have permission');
  expect(screen.queryByText(/private backend detail/)).not.toBeInTheDocument();
  expect(posted(f, 'POST /api/v1/requests')!.body.duration_seconds).toBe(3600);
});
