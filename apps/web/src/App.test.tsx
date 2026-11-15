import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const json = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body });
const me = { sub: "u1", email: "a@example.com", roles: ["requester", "approver"], csrf_token: "tok-9" };

function stub(routes: Record<string, unknown>) {
  const all: Record<string, unknown> = { "/api/v1/grants": json(200, { items: [] }), ...routes };
  const f = vi.fn(async (url: string) => (url in all ? all[url] : json(404, {})));
  vi.stubGlobal("fetch", f);
  return f;
}

it("401 from /me renders the signed-out view with a login link", async () => {
  stub({ "/api/v1/me": json(401, { code: "unauthenticated", message: "x" }) });
  render(<App />);
  const link = await screen.findByRole("link", { name: /sign in/i });
  expect(link).toHaveAttribute("href", "/auth/login");
});

it("signed-in header shows email and roles; list uses honest labels", async () => {
  stub({
    "/api/v1/me": json(200, me),
    "/api/v1/requests": json(200, {
      items: [
        { id: "r1", status: "ACTIVE" },
        { id: "r2", status: "EXPIRED" },
        { id: "r3", status: "REVOKED" },
        { id: "r4", status: "REVOKE_OVERDUE" },
      ],
    }),
  });
  render(<App />);
  expect(await screen.findByText("a@example.com")).toBeInTheDocument();
  expect(screen.getByText(/requester, approver/)).toBeInTheDocument();
  expect(await screen.findByText("verified active")).toBeInTheDocument();
  expect(screen.getByText("expired, may still be assigned")).toBeInTheDocument();
  expect(screen.getByText("edge revoked; existing sessions may persist")).toBeInTheDocument();
  expect(screen.getByText("revocation overdue")).toBeInTheDocument();
});

it("logout sends the CSRF header and returns to signed-out", async () => {
  const f = stub({
    "/api/v1/me": json(200, me),
    "/api/v1/requests": json(200, { items: [] }),
    "/auth/logout": json(204, null),
  });
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: /log ?out/i }));
  await waitFor(() => expect(screen.getByRole("link", { name: /sign in/i })).toBeInTheDocument());
  const call = (f.mock.calls as unknown as [string, RequestInit][]).find((c) => c[0] === "/auth/logout")!;
  expect((call[1].headers as Record<string, string>)["X-CSRF-Token"]).toBe("tok-9");
});

it("401 from the request list returns to the signed-out view", async () => {
  stub({
    "/api/v1/me": json(200, me),
    "/api/v1/requests": json(401, { code: "unauthenticated", message: "x" }),
  });
  render(<App />);
  expect(await screen.findByRole("link", { name: /sign in/i })).toBeInTheDocument();
  expect(screen.queryByText("a@example.com")).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it("non-401 list failure shows an error and no false empty state", async () => {
  stub({ "/api/v1/me": json(200, me), "/api/v1/requests": json(500, {}) });
  render(<App />);
  expect(await screen.findByRole("alert")).toHaveTextContent(/could not load requests/i);
  expect(screen.queryByText("No requests.")).not.toBeInTheDocument();
});

it("shows a loading state while requests load, never 'No requests.'", async () => {
  let release: (v: unknown) => void = () => {};
  const pending = new Promise((r) => (release = r));
  const f = vi.fn(async (url: string) =>
    url === "/api/v1/me" ? json(200, me) : url === "/api/v1/requests" ? pending : json(404, {}),
  );
  vi.stubGlobal("fetch", f);
  render(<App />);
  expect(await screen.findByText(/loading requests/i)).toBeInTheDocument();
  expect(screen.queryByText("No requests.")).not.toBeInTheDocument();
  release(json(200, { items: [] }));
  expect(await screen.findByText("No requests.")).toBeInTheDocument();
});

it("logout failure is shown, session stays signed in, button re-enabled", async () => {
  stub({
    "/api/v1/me": json(200, me),
    "/api/v1/requests": json(200, { items: [] }),
    "/auth/logout": json(500, {}),
  });
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: /log ?out/i }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/log ?out failed/i);
  expect(screen.getByText("a@example.com")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /log ?out/i })).toBeEnabled();
});

it("logout shows progress and disables the button while in flight", async () => {
  let release: (v: unknown) => void = () => {};
  const pending = new Promise((r) => (release = r));
  const f = vi.fn(async (url: string) =>
    url === "/api/v1/me"
      ? json(200, me)
      : url === "/api/v1/requests"
        ? json(200, { items: [] })
        : url === "/auth/logout"
          ? pending
          : url === "/api/v1/grants"
          ? json(200, { items: [] })
          : json(404, {}),
  );
  vi.stubGlobal("fetch", f);
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: /log ?out/i }));
  expect(await screen.findByRole("button", { name: /logging out/i })).toBeDisabled();
  release(json(204, null));
  expect(await screen.findByRole("link", { name: /sign in/i })).toBeInTheDocument();
});

it("logout 401 means the session is already gone: signed out, no error", async () => {
  stub({
    "/api/v1/me": json(200, me),
    "/api/v1/requests": json(200, { items: [] }),
    "/auth/logout": json(401, {}),
  });
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: /log ?out/i }));
  expect(await screen.findByRole("link", { name: /sign in/i })).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it("list error offers retry; success clears the error and shows the list", async () => {
  let n = 0;
  const f = vi.fn(async (url: string) =>
    url === "/api/v1/me"
      ? json(200, me)
      : url === "/api/v1/requests"
        ? ++n === 1
          ? json(500, {})
          : json(200, { items: [{ id: "r1", status: "ACTIVE" }] })
        : url === "/api/v1/grants"
          ? json(200, { items: [] })
          : json(404, {}),
  );
  vi.stubGlobal("fetch", f);
  render(<App />);
  expect(await screen.findByRole("alert")).toHaveTextContent(/could not load requests/i);
  fireEvent.click(screen.getByRole("button", { name: /retry/i }));
  expect(await screen.findByText("verified active")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it("IAM navigation: new request, request detail, and admin only for admins", async () => {
  const mk = (roles: string[]) => ({ ...me, roles, identity_mappings: [] });
  stub({ "/api/v1/me": json(200, mk(["requester"])), "/api/v1/requests": json(200, { items: [{ id: "r1", status: "PENDING_APPROVAL" }] }) });
  render(<App />);
  expect(await screen.findByText("r1")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Admin" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "New AWS request" }));
  expect(screen.getByText(/no active aws identity mapping/i)).toBeInTheDocument();
  cleanup();
  stub({ "/api/v1/me": json(200, mk(["admin"])), "/api/v1/requests": json(200, { items: [] }) });
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: "Admin" }));
  expect(screen.getByRole("region", { name: "Scopes" })).toBeInTheDocument();
});

it("opens the GitHub view for OAuth callbacks while signed in", async () => {
  window.history.replaceState(null, "", "/?github_link=callback&code=abc&state=xyz");
  const f = stub({ "/api/v1/me": json(200, me), "/api/v1/requests": json(200, { items: [] }), "/api/v1/github/orgs": json(200, { items: [] }), "/api/v1/github/link/complete": json(202, {}), "/api/v1/github/link": json(200, { linked: true, login: "alice", github_user_id: 42 }) });
  render(<App />);
  expect(await screen.findByText(/alice.*42/)).toBeInTheDocument();
  expect(await screen.findByRole("region", { name: "New GitHub request" })).toBeInTheDocument();
  expect(f.mock.calls.some(([u]) => u === "/api/v1/github/link/complete")).toBe(true);
  expect(window.location.search).toBe("");
  window.history.replaceState(null, "", "/");
});

it("loads requestable orgs after OAuth completion so the linked identity is current", async () => {
  window.history.replaceState(null, "", "/?github_link=callback&code=abc&state=xyz");
  let release: (value: unknown) => void = () => {};
  const pending = new Promise((r) => { release = r; });
  const f = vi.fn(async (url: string) => url === "/api/v1/me" ? json(200, me)
    : url === "/api/v1/requests" ? json(200, { items: [] })
    : url === "/api/v1/github/link/complete" ? pending
    : url === "/api/v1/github/link" ? json(200, { linked: true, login: "alice", github_user_id: 42 })
    : json(200, { items: [] }));
  vi.stubGlobal("fetch", f);
  render(<App />);
  await waitFor(() => expect(f.mock.calls.some(([u]) => u === "/api/v1/github/link/complete")).toBe(true));
  expect(f.mock.calls.some(([u]) => u === "/api/v1/github/orgs")).toBe(false);
  release(json(202, {}));
  expect(await screen.findByRole("region", { name: "New GitHub request" })).toBeInTheDocument();
  await waitFor(() => expect(f.mock.calls.some(([u]) => u === "/api/v1/github/orgs")).toBe(true));
  window.history.replaceState(null, "", "/");
});
