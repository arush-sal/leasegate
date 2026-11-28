import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import axe from "axe-core";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { json, stub } from "@/testkit";
import { Approvals } from "./Approvals";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const entitlement = { kind: "mock_edge", permission: "read" };
const request = { id: "r1", version: 2, provider: "mock", status: "PENDING_APPROVAL", duration_seconds: 21600, reason: "debug", edge_key: "mock/logs", entitlement, requester_id: "11111111-2222", created_at: new Date().toISOString() };

const renderList = () => render(
  <MemoryRouter initialEntries={["/approvals"]}>
    <Routes>
      <Route path="/approvals" element={<Approvals />} />
      <Route path="/approvals/:id" element={<p>detail open</p>} />
    </Routes>
  </MemoryRouter>,
);

it("lists only pending requests with deadline, stats and a link to the detail route", async () => {
  const f = stub({ "GET /api/v1/requests": json(200, { items: [{ ...request, approval_expires_at: new Date(Date.now() + 120_000).toISOString() }, { ...request, id: "old", status: "REJECTED" }, { ...request, id: "r2", emergency: true }] }) });
  const { container } = renderList();
  const list = await screen.findByRole("list");
  expect(within(list).getAllByRole("link")).toHaveLength(2);
  expect(f.mock.calls.some(([u]) => u.includes("status=PENDING_APPROVAL"))).toBe(true);
  expect(screen.getByText(/^2m( 0s)? left$|^1m 59s left$/)).toBeInTheDocument();
  expect(screen.getByText("Deadline within 1 hour").nextSibling).toHaveTextContent("1");
  expect(screen.getByText("Emergency", { selector: "p" }).nextSibling).toHaveTextContent("1");
  expect((await axe.run(container, { rules: { "color-contrast": { enabled: false } } })).violations.map((v) => v.id)).toEqual([]);
  fireEvent.click(within(list).getAllByRole("link")[0]);
  expect(await screen.findByText("detail open")).toBeInTheDocument();
});

it("empty inbox says so and pages with the before cursor", async () => {
  const f = stub({ "GET /api/v1/requests": json(200, { items: [], next_cursor: "c2" }) });
  renderList();
  expect(await screen.findByText("You're all caught up")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  await waitFor(() => expect(f.mock.calls.some(([u]) => u.includes("before=c2"))).toBe(true));
});

it('shows requester email and falls back to a short id', async () => {
  stub({ 'GET /api/v1/requests': json(200, { items: [{ ...request, requester_email: 'bob@example.com' }, { ...request, id: 'r2' }] }) });
  renderList();
  expect(await screen.findByText('bob@example.com')).toBeInTheDocument();
  expect(screen.getByText('11111111...')).toBeInTheDocument();
});
