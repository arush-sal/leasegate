import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import axe from "axe-core";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { Grants } from "./Grants";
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
