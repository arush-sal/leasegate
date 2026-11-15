import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";

afterEach(() => vi.unstubAllGlobals());

const json = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body });
const me = { sub: "u1", email: "a@example.com", roles: ["requester", "approver"], csrf_token: "tok-9" };

function stub(routes: Record<string, unknown>) {
  const f = vi.fn(async (url: string) => (url in routes ? routes[url] : json(404, {})));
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
