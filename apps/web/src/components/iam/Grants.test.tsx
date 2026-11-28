import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import axe from "axe-core";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { Grants, GrantItem } from "./Grants";
import type { Schemas } from "@/api/client";
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const routed = (ui: React.ReactNode) => render(<MemoryRouter>{ui}</MemoryRouter>);

it("labels invited grants pending, never active", async () => {
  stub({ "GET /api/v1/grants": json(200, { items: [{ id: "g1", state: "INVITED", edge_key: "github/10/repo/20/collab/42", invitation_deadline: "2026-11-20T00:00:00Z" }] }) });
  render(<Grants />);
  expect(await screen.findByText(/^Invitation pending until/)).toHaveTextContent(/until .*2026.*; not active$/);
  expect(screen.queryByText("verified active")).not.toBeInTheDocument();
});

it("grants show timeline, extend needs approval, surrender uses version", async () => {
  const f = stub({ "GET /api/v1/grants": json(200, { items: [{ id: "g1", version: 3, state: "ACTIVE", edge_key: "logs", created_at: "2026-11-01T00:00:00Z", activated_at: "2026-11-02T00:00:00Z", expires_at: "2099-11-03T00:00:00Z" }] }), "POST /api/v1/grants/g1/extend": json(202, {}), "POST /api/v1/grants/g1/surrender": json(202, {}) });
  const { container } = routed(<Grants csrf="c" canManage />);
  const row = await screen.findByRole("listitem", { name: "Grant g1" });
  expect(within(row).getByText("verified active")).toBeInTheDocument();
  expect(within(row).getByRole("link", { name: "Details" })).toHaveAttribute("href", "/grants/g1");
  expect(screen.getByRole("list", { name: "Grant timeline" }).querySelector('time[datetime="2026-11-02T00:00:00Z"]')).not.toBeNull();
  fireEvent.change(screen.getByLabelText("Extension reason"), { target: { value: "debug" } });
  expect((await axe.run(container, { rules: { "color-contrast": { enabled: false } } })).violations.map((v) => v.id)).toEqual([]);
  fireEvent.click(screen.getByRole("button", { name: "Extend" }));
  expect(await within(row).findByRole("status")).toHaveTextContent("needs approval");
  expect(posted(f, "POST /api/v1/grants/g1/extend")!.body).toEqual({ version: 3, duration_seconds: 21600, reason: "debug" });
  fireEvent.click(screen.getByRole("button", { name: "Surrender" }));
  await waitFor(() => expect(posted(f, "POST /api/v1/grants/g1/surrender")!.body).toEqual({ version: 3 }));
});

it("extend errors explain the code", async () => {
  stub({ "GET /api/v1/grants": json(200, { items: [{ id: "g1", state: "ACTIVE" }] }), "POST /api/v1/grants/g1/extend": json(503, { code: "UNAVAILABLE" }) });
  render(<Grants csrf="c" canManage />);
  fireEvent.change(await screen.findByLabelText("Extension reason"), { target: { value: "debug" } });
  fireEvent.click(screen.getByRole("button", { name: "Extend" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/UNAVAILABLE.*temporarily unavailable/i);
});

it("read-only viewers get no actions; the filter hides ended grants", async () => {
  stub({ "GET /api/v1/grants": json(200, { items: [{ id: "g1", state: "ACTIVE" }, { id: "g2", state: "REVOKED" }] }) });
  render(<Grants />);
  await screen.findByRole("listitem", { name: "Grant g2" });
  expect(screen.queryByRole("button", { name: /Extend|Surrender/ })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Current" }));
  expect(screen.queryByRole("listitem", { name: "Grant g2" })).not.toBeInTheDocument();
  expect(screen.getByRole("listitem", { name: "Grant g1" })).toBeInTheDocument();
});

it("admin revoke requires confirmation and reason, sends version and refreshes", async () => {
  const f = stub({ "GET /api/v1/grants": json(200, { items: [{ id: "g1", version: 7, state: "ACTIVE" }] }), "POST /api/v1/admin/grants/g1/revoke": json(202, {}) });
  render(<Grants csrf="csrf" admin />);
  fireEvent.click(await screen.findByRole("button", { name: "Admin revoke" }));
  const panel = screen.getByRole("group", { name: "Confirm admin revoke" });
  const confirm = within(panel).getByRole("button", { name: "Confirm revoke" });
  expect(confirm).toBeDisabled();
  fireEvent.change(within(panel).getByLabelText("Revocation reason"), { target: { value: " incident resolved " } });
  fireEvent.click(confirm);
  expect(await screen.findByRole("status")).toHaveTextContent("Admin revocation submitted");
  const request = posted(f, "POST /api/v1/admin/grants/g1/revoke")!;
  expect(request.body).toEqual({ version: 7, reason: "incident resolved" });
  expect(request.headers.headers["X-CSRF-Token"]).toBe("csrf");
  expect(request.headers.headers["Idempotency-Key"]).toBeTruthy();
  expect(f.mock.calls.filter(([url]) => url === "/api/v1/grants").length).toBe(2);
});

it.each([{ admin: false, state: "ACTIVE" }, { admin: true, state: "REVOKED" }, { admin: true, state: "INVITED" }])("hides admin revoke for $admin/$state", async ({ admin, state }) => {
  stub({ "GET /api/v1/grants": json(200, { items: [{ id: "g1", state }] }) });
  render(<Grants admin={admin} />);
  await screen.findByRole("listitem", { name: "Grant g1" });
  expect(screen.queryByRole("button", { name: "Admin revoke" })).not.toBeInTheDocument();
});

it("admin revoke can be cancelled and reports server errors", async () => {
  stub({ "GET /api/v1/grants": json(200, { items: [{ id: "g1", version: 1, state: "EXPIRED" }] }), "POST /api/v1/admin/grants/g1/revoke": json(409, { code: "CONFLICT", message: "Grant changed" }) });
  render(<Grants admin />);
  fireEvent.click(await screen.findByRole("button", { name: "Admin revoke" }));
  fireEvent.click(screen.getByRole("button", { name: "Cancel revoke" }));
  expect(screen.queryByRole("group", { name: "Confirm admin revoke" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Admin revoke" }));
  fireEvent.change(screen.getByLabelText("Revocation reason"), { target: { value: "incident" } });
  fireEvent.click(screen.getByRole("button", { name: "Confirm revoke" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("CONFLICT");
});

it('extension converts minutes to seconds and rejects invalid durations', async () => {
  const f = stub({ "POST /api/v1/grants/g1/extend": json(202, {}) });
  render(<GrantItem g={{ id: 'g1', version: 3, state: 'ACTIVE' } as Schemas['Grant']} csrf="c" canManage refresh={async () => {}} />);
  fireEvent.change(screen.getByLabelText('Extension reason'), { target: { value: 'debug' } });
  fireEvent.change(screen.getByLabelText('Extension duration unit'), { target: { value: 'minutes' } });
  fireEvent.change(screen.getByLabelText('Extension duration'), { target: { value: '0.001' } });
  expect(screen.getByRole('button', { name: 'Extend' })).toBeDisabled();
  expect(screen.getByLabelText('Extension duration')).toHaveAttribute('aria-invalid', 'true');
  fireEvent.change(screen.getByLabelText('Extension duration'), { target: { value: '2' } });
  fireEvent.click(screen.getByRole('button', { name: 'Extend' }));
  await waitFor(() => expect(posted(f, 'POST /api/v1/grants/g1/extend')!.body).toEqual({ version: 3, duration_seconds: 120, reason: 'debug' }));
});

it.each([true, false])('shows revoked-by email with id fallback: %s', emails => {
  routed(<ul><GrantItem g={{ id: 'g', state: 'REVOKED', early_revoked_by: '12345678-1234-1234', early_revoked_by_email: emails ? 'admin@example.com' : undefined } as Schemas['Grant']} csrf="c" canManage={false} refresh={async () => {}} detail /></ul>);
  expect(screen.getByText(emails ? 'admin@example.com' : '12345678...')).toBeInTheDocument();
});
