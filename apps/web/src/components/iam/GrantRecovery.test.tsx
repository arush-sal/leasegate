import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { json, posted, stub, stubDialog } from "@/testkit";
import { Toaster, dismissToast } from "@/components/ui/toast";
import { GrantItem } from "./Grants";
import type { Schemas } from "@/api/client";

beforeEach(stubDialog);
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  for (let i = 0; i < 100; i++) dismissToast(i);
});

const grant = (o: Partial<Schemas["Grant"]>) => ({ id: "g1", version: 1, state: "ACTIVE", ...o }) as Schemas["Grant"];
const show = (o: Partial<Schemas["Grant"]>, p: { admin?: boolean; detail?: boolean; refresh?: () => Promise<void> } = {}) =>
  render(<><ul><GrantItem g={grant(o)} csrf="tok" canManage={false} admin={p.admin ?? true} detail={p.detail ?? true} refresh={p.refresh ?? (async () => {})} /></ul><Toaster /></>);
const button = (name: string) => screen.queryByRole("button", { name });

it.each(["PROVISIONING", "INVITED", "VERIFYING", "ACTIVE", "EXPIRED", "REVOKING", "VERIFY_REVOKE", "REVOKE_OVERDUE"])("offers force revoke to admins for %s", (state) => {
  show({ state: state as Schemas["Grant"]["state"] });
  expect(button("Force revoke")).toBeInTheDocument();
});

it.each(["PLANNED", "PREFLIGHT", "BLOCKED", "REVOKED", "RELEASED", "CANCELLED"])("has no force revoke for %s", (state) => {
  show({ state: state as Schemas["Grant"]["state"] });
  expect(button("Force revoke")).not.toBeInTheDocument();
  expect(button("Retry revoke")).not.toBeInTheDocument();
});

it.each([
  { state: "REVOKING", revoke_held: true, shown: true },
  { state: "REVOKE_OVERDUE", revoke_held: false, shown: true },
  { state: "REVOKING", revoke_held: false, shown: false },
  { state: "ACTIVE", revoke_held: undefined, shown: false },
])("retry revoke for $state held=$revoke_held is $shown", ({ state, revoke_held, shown }) => {
  show({ state: state as Schemas["Grant"]["state"], revoke_held });
  expect(!!button("Retry revoke")).toBe(shown);
});

it.each([{ admin: false, detail: true }, { admin: true, detail: false }])("hides recovery actions for admin=$admin detail=$detail", ({ admin, detail }) => {
  show({ state: "REVOKE_OVERDUE", revoke_held: true }, { admin, detail });
  expect(button("Force revoke")).not.toBeInTheDocument();
  expect(button("Retry revoke")).not.toBeInTheDocument();
});

it.each([
  { label: "Force revoke", path: "force-revoke", outcome: "queued", text: "Force revoke queued. The worker's result will appear on this grant." },
  { label: "Retry revoke", path: "retry-revoke", outcome: "queued", text: "Revoke retry queued." },
  { label: "Force revoke", path: "force-revoke", outcome: "already_queued", text: "A revoke is already queued or running for this grant." },
  { label: "Retry revoke", path: "retry-revoke", outcome: "already_queued", text: "A revoke is already queued or running for this grant." },
])("$label posts the trimmed reason and reports $outcome", async ({ label, path, outcome, text }) => {
  const key = `POST /api/v1/admin/grants/g1/${path}`;
  const f = stub({ [key]: json(202, { operation_id: "o", status_url: "/x", status: "REVOKING", outcome }) });
  const refresh = vi.fn(async () => {});
  show({ state: "REVOKE_OVERDUE" }, { refresh });
  fireEvent.click(screen.getByRole("button", { name: label }));
  const dialog = screen.getByRole("dialog", { name: label });
  const confirm = within(dialog).getByRole("button", { name: `Confirm ${label.toLowerCase()}` });
  expect(confirm).toBeDisabled();
  const reason = within(dialog).getByLabelText("Reason");
  fireEvent.change(reason, { target: { value: "   " } });
  expect(confirm).toBeDisabled();
  expect(reason).toHaveAttribute("maxlength", "2000");
  fireEvent.change(reason, { target: { value: " incident 12 " } });
  fireEvent.click(confirm);
  expect(await screen.findByText(text)).toBeInTheDocument();
  const req = posted(f, key)!;
  expect(req.body).toEqual({ reason: "incident 12" });
  expect(req.headers.headers["X-CSRF-Token"]).toBe("tok");
  expect(req.headers.headers["Idempotency-Key"]).toBeTruthy();
  expect(refresh).toHaveBeenCalledTimes(1);
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
});

it("explains what force revoke overrides", () => {
  show({ state: "ACTIVE" });
  fireEvent.click(screen.getByRole("button", { name: "Force revoke" }));
  expect(screen.getByRole("dialog")).toHaveTextContent(/stale eligibility evidence.*protect tag added after apply.*audit.*LeaseGate can prove it created/);
});

it("keeps the dialog open with the server error on 409, and cancel clears the reason", async () => {
  stub({ "POST /api/v1/admin/grants/g1/force-revoke": json(409, { code: "REVOKE_UNSAFE", message: "no proof" }) });
  const refresh = vi.fn(async () => {});
  show({ state: "ACTIVE" }, { refresh });
  fireEvent.click(screen.getByRole("button", { name: "Force revoke" }));
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "x" } });
  fireEvent.click(screen.getByRole("button", { name: "Confirm force revoke" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/REVOKE_UNSAFE.*cannot be safely revoked/);
  expect(refresh).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  fireEvent.click(screen.getByRole("button", { name: "Force revoke" }));
  expect(screen.getByLabelText("Reason")).toHaveValue("");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});
