import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { IdentityMappings } from "./IdentityMappings";
import { ResourceSelection } from "./ResourceSelection";
import { Scopes } from "./Scopes";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const res = (o: object) => ({ id: "x1", provider: "aws", kind: "resource", resource_type: "group", parent_keys: [], eligibility: "UNKNOWN", ...o });

it("selection shows state and reason, and echoes the evidence digest it displayed", async () => {
  const f = stub({
    "GET /api/v1/resources": json(200, { items: [res({ key: "aws/1/iam/group/a", name: "a", evidence_digest: "ev-1" }), res({ id: "x2", key: "aws/1/iam/group/b", name: "b", admin_selection: "EXCLUDED", selection_reason: "prod only", evidence_digest: "ev-2" })], next_cursor: null }),
    "POST /api/v1/admin/resources/x1/selection": json(202, { operation_id: "o", status_url: "/x", status: "ok", entity_id: "x1" }),
  });
  render(<ResourceSelection csrf="tok" />);
  expect(await screen.findByText(/EXCLUDED/)).toBeInTheDocument();
  expect(screen.getByText(/prod only/)).toBeInTheDocument();
  expect(screen.getAllByText(/evidence ev-/)).toHaveLength(2);
  fireEvent.change(screen.getByLabelText(/reason for a/i), { target: { value: "ok" } });
  fireEvent.click(screen.getByRole("button", { name: /mark a manageable/i }));
  await waitFor(() => expect(posted(f, "POST /api/v1/admin/resources/x1/selection")).toBeDefined());
  expect(posted(f, "POST /api/v1/admin/resources/x1/selection")!.body).toEqual({ selection: "MANAGEABLE", reason: "ok", evidence_digest: "ev-1" });
});

it("selection 409 tells the admin the evidence changed and reloads", async () => {
  const f = stub({
    "GET /api/v1/resources": json(200, { items: [res({ key: "aws/1/iam/group/a", name: "a", evidence_digest: "ev-1" })], next_cursor: null }),
    "POST /api/v1/admin/resources/x1/selection": json(409, { code: "EVIDENCE_CHANGED", message: "evidence changed" }),
  });
  render(<ResourceSelection csrf="tok" />);
  fireEvent.change(await screen.findByLabelText(/reason for a/i), { target: { value: "ok" } });
  fireEvent.click(screen.getByRole("button", { name: /mark a excluded/i }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/evidence changed/);
  await waitFor(() => expect(f.mock.calls.filter(([u]) => String(u).startsWith("/api/v1/resources")).length).toBe(2));
});

it("scopes list and register", async () => {
  const f = stub({
    "GET /api/v1/admin/scopes": json(200, { items: [{ id: "s1", provider: "aws", scope_key: "aws/111122223333", status: "approved", allowed_catalogs: [], created_at: "t", protect_tag_key: "k", protect_tag_value: "v" }] }),
    "POST /api/v1/admin/scopes": json(202, { operation_id: "o", status_url: "/x", status: "ok" }),
  });
  render(<Scopes csrf="tok" />);
  expect(await screen.findByText("aws/111122223333")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText(/account id/i), { target: { value: "444455556666" } });
  fireEvent.change(screen.getByLabelText(/protect tag key/i), { target: { value: "protect" } });
  fireEvent.change(screen.getByLabelText(/protect tag value/i), { target: { value: "true" } });
  fireEvent.change(screen.getByLabelText(/^reason/i), { target: { value: "onboard" } });
  fireEvent.click(screen.getByRole("button", { name: /register scope/i }));
  await waitFor(() => expect(posted(f, "POST /api/v1/admin/scopes")).toBeDefined());
  expect(posted(f, "POST /api/v1/admin/scopes")!.body).toEqual({ provider: "aws", scope_key: "444455556666", protect_tag_key: "protect", protect_tag_value: "true", reason: "onboard" });
});

it("scopes reject a non 12-digit account id client side", async () => {
  stub({ "GET /api/v1/admin/scopes": json(200, { items: [] }) });
  render(<Scopes csrf="tok" />);
  fireEvent.change(await screen.findByLabelText(/account id/i), { target: { value: "123" } });
  expect(screen.getByRole("button", { name: /register scope/i })).toBeDisabled();
});

it("mapping: search identity, pick discovered user, create; revoke an active mapping", async () => {
  const f = stub({
    "GET /api/v1/admin/identities": json(200, { items: [{ id: "i1", issuer: "x", subject: "s", email: "bob@e.com", status: "active" }], next_cursor: null }),
    "GET /api/v1/resources": json(200, { items: [res({ id: "u1", key: "aws/1/iam/user/bob", name: "bob", resource_type: "user" })], next_cursor: null }),
    "GET /api/v1/admin/identity-mappings": json(200, { items: [{ id: "m1", identity_id: "i2", provider: "aws", principal_key: "aws/1/iam/user/zed", principal_id: "AIDAZ", status: "active", verification_method: "admin", created_at: "t" }], next_cursor: null }),
    "POST /api/v1/admin/identity-mappings": json(202, { operation_id: "o", status_url: "/x", status: "ok", entity_id: "m2" }),
    "POST /api/v1/admin/identity-mappings/m1/revoke": json(202, { operation_id: "o", status_url: "/x", status: "ok" }),
  });
  render(<IdentityMappings csrf="tok" />);
  fireEvent.change(await screen.findByLabelText(/search identity/i), { target: { value: "bob" } });
  fireEvent.click(screen.getByRole("button", { name: /^search/i }));
  fireEvent.click(await screen.findByRole("radio", { name: /bob@e.com/ }));
  fireEvent.click(await screen.findByRole("radio", { name: /aws\/1\/iam\/user\/bob/ }));
  fireEvent.change(screen.getByLabelText(/mapping reason/i), { target: { value: "verified in ticket" } });
  fireEvent.click(screen.getByRole("button", { name: /create mapping/i }));
  await waitFor(() => expect(posted(f, "POST /api/v1/admin/identity-mappings")).toBeDefined());
  expect(posted(f, "POST /api/v1/admin/identity-mappings")!.body).toEqual({ identity_id: "i1", provider: "aws", principal_key: "aws/1/iam/user/bob", reason: "verified in ticket" });
  fireEvent.change(screen.getByLabelText(/revoke reason for aws\/1\/iam\/user\/zed/i), { target: { value: "left" } });
  fireEvent.click(screen.getByRole("button", { name: /revoke aws\/1\/iam\/user\/zed/i }));
  await waitFor(() => expect(posted(f, "POST /api/v1/admin/identity-mappings/m1/revoke")!.body).toEqual({ reason: "left" }));
});
