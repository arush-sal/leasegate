import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { json, posted, stub, stubDialog } from "@/testkit";
import { Toaster, dismissToast } from "@/components/ui/toast";
import { Identities } from "./Identities";

beforeEach(stubDialog);
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  for (let i = 0; i < 100; i++) dismissToast(i);
});

const who = (id: string, email: string, o: object = {}) => ({ id, issuer: "x", subject: id, email, status: "active", ...o });
const page = (items: object[], next_cursor: string | null = null) => json(200, { items, next_cursor });
const list = [
  who("me", "admin@e.com"),
  who("i1", "bob@e.com"),
  who("i2", "eve@e.com", { status: "disabled", disabled_at: "2026-11-01T00:00:00Z", disabled_reason: "left the company" }),
];
const preview = { identity_id: "i1", status: "active", self: false, active_grants: 2, in_flight_grants: 3, revoking_grants: 4, pending_requests: 5, live_sessions: 6 };
const show = () => render(<><Identities csrf="tok" selfId="me" /><Toaster /></>);
const row = async (email: string) => (await screen.findByText(email)).closest("li")!;
const reads = (f: ReturnType<typeof stub>) => f.mock.calls.filter(([u, i]) => i?.method === "GET" && u.split("?")[0] === "/api/v1/admin/identities").length;

it("lists identities with status badges and disable details", async () => {
  stub({ "GET /api/v1/admin/identities": page(list) });
  show();
  expect(within(await row("bob@e.com")).getByText("active")).toHaveClass("text-success");
  const eve = await row("eve@e.com");
  expect(within(eve).getByText("disabled")).toHaveClass("text-danger");
  expect(eve).toHaveTextContent("left the company");
  expect(eve.querySelector('time[datetime="2026-11-01T00:00:00Z"]')).not.toBeNull();
});

it("never offers end all on yourself or on disabled identities", async () => {
  stub({ "GET /api/v1/admin/identities": page(list) });
  show();
  expect(within(await row("bob@e.com")).getByRole("button", { name: "End all" })).toBeInTheDocument();
  expect(within(await row("admin@e.com")).queryByRole("button")).not.toBeInTheDocument();
  expect(within(await row("eve@e.com")).queryByRole("button", { name: "End all" })).not.toBeInTheDocument();
  expect(within(await row("eve@e.com")).getByRole("button", { name: "Re-enable" })).toBeInTheDocument();
});

it("searches by email and pages", async () => {
  const f = stub({ "GET /api/v1/admin/identities": page(list, "c1") });
  show();
  await row("bob@e.com");
  fireEvent.change(screen.getByLabelText("Search identity (email)"), { target: { value: "bob" } });
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  await waitFor(() => expect(f.mock.calls.at(-1)![0]).toBe("/api/v1/admin/identities?email=bob"));
  await waitFor(() => expect(screen.getByRole("button", { name: "Next page" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  await waitFor(() => expect(f.mock.calls.at(-1)![0]).toBe("/api/v1/admin/identities?email=bob&before=c1"));
});

it("previews, requires a reason, posts end all, toasts counts and reloads", async () => {
  const f = stub({
    "GET /api/v1/admin/identities": page(list),
    "GET /api/v1/admin/identities/i1/end-all": json(200, preview),
    "POST /api/v1/admin/identities/i1/end-all": json(202, { operation_id: "o", status_url: "/x", status: "disabled", entity_id: "i1", outcome: "queued", counts: { sessions_revoked: 6, requests_cancelled: 5, grants_cancelled: 1, grants_force_revoked: 7, grants_refused: 1 } }),
  });
  show();
  fireEvent.click(within(await row("bob@e.com")).getByRole("button", { name: "End all" }));
  const dialog = screen.getByRole("dialog", { name: "End all access for bob@e.com" });
  const confirm = within(dialog).getByRole("button", { name: "Confirm end all" });
  expect(confirm).toBeDisabled();
  fireEvent.change(within(dialog).getByLabelText("Reason"), { target: { value: " offboarding " } });
  expect(confirm).toBeDisabled(); // preview not loaded yet
  for (const [label, n] of [["Active grants", 2], ["In-flight grants", 3], ["Revoking or held grants", 4], ["Pending requests", 5], ["Live sessions", 6]] as const) {
    expect((await within(dialog).findByText(label)).nextSibling).toHaveTextContent(String(n));
  }
  expect(dialog).toHaveTextContent("Provider sessions already issued are not terminated");
  fireEvent.click(confirm);
  expect(await screen.findByText("Access ended for bob@e.com")).toBeInTheDocument();
  expect(screen.getByText("Sessions revoked: 6. Requests cancelled: 5. Grants cancelled: 1. Force revokes queued: 7. Refused: 1.")).toBeInTheDocument();
  const req = posted(f, "POST /api/v1/admin/identities/i1/end-all")!;
  expect(req.body).toEqual({ reason: "offboarding" });
  expect(req.headers.headers["X-CSRF-Token"]).toBe("tok");
  await waitFor(() => expect(reads(f)).toBe(2));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
});

it("shows preview and write errors in the dialog", async () => {
  stub({
    "GET /api/v1/admin/identities": page(list),
    "GET /api/v1/admin/identities/i1/end-all": json(503, { code: "UNAVAILABLE" }),
  });
  show();
  fireEvent.click(within(await row("bob@e.com")).getByRole("button", { name: "End all" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("UNAVAILABLE");
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "x" } });
  expect(screen.getByRole("button", { name: "Confirm end all" })).toBeDisabled();
});

it("reports a refused end all", async () => {
  stub({
    "GET /api/v1/admin/identities": page(list),
    "GET /api/v1/admin/identities/i1/end-all": json(200, preview),
    "POST /api/v1/admin/identities/i1/end-all": json(400, { code: "INVALID_REQUEST" }),
  });
  show();
  fireEvent.click(within(await row("bob@e.com")).getByRole("button", { name: "End all" }));
  await screen.findByText("Live sessions");
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "x" } });
  fireEvent.click(screen.getByRole("button", { name: "Confirm end all" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("INVALID_REQUEST");
});

it.each([
  { outcome: undefined, title: "Identity re-enabled" },
  { outcome: "unchanged", title: "Identity was already active" },
])("re-enables with a reason: $title", async ({ outcome, title }) => {
  const f = stub({
    "GET /api/v1/admin/identities": page(list),
    "POST /api/v1/admin/identities/i2/enable": json(202, { operation_id: "o", status_url: "/x", status: "active", outcome }),
  });
  show();
  fireEvent.click(within(await row("eve@e.com")).getByRole("button", { name: "Re-enable" }));
  const confirm = screen.getByRole("button", { name: "Confirm re-enable" });
  expect(confirm).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: " rehired " } });
  fireEvent.click(confirm);
  expect(await screen.findByText(title)).toBeInTheDocument();
  expect(posted(f, "POST /api/v1/admin/identities/i2/enable")!.body).toEqual({ reason: "rehired" });
  await waitFor(() => expect(reads(f)).toBe(2));
});

it("shows list errors", async () => {
  stub({ "GET /api/v1/admin/identities": json(403, { code: "FORBIDDEN" }) });
  show();
  expect(await screen.findByRole("alert")).toHaveTextContent("FORBIDDEN");
});
