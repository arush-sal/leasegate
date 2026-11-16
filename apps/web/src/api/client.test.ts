import { afterEach, expect, it, vi } from "vitest";
import { getMe, listRequests, logout } from "./client";

afterEach(() => vi.unstubAllGlobals());

const json = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body });

it("getMe sends same-origin credentials and returns null on 401", async () => {
  const f = vi.fn().mockResolvedValue(json(401, { code: "unauthenticated", message: "x" }));
  vi.stubGlobal("fetch", f);
  expect(await getMe()).toBeNull();
  expect(f.mock.calls[0][0]).toBe("/api/v1/me");
  expect(f.mock.calls[0][1].credentials).toBe("same-origin");
});

it("getMe throws on non-401 failure", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(500, {})));
  await expect(getMe()).rejects.toThrow("HTTP 500");
});

it("logout POSTs /auth/logout with the CSRF token from /me", async () => {
  const f = vi.fn().mockResolvedValue(json(204, null));
  vi.stubGlobal("fetch", f);
  await logout("tok-1");
  const [url, init] = f.mock.calls[0];
  expect(url).toBe("/auth/logout");
  expect(init.method).toBe("POST");
  expect(init.credentials).toBe("same-origin");
  expect(init.headers["X-CSRF-Token"]).toBe("tok-1");
});

it("logout treats 401 as already signed out, other failures throw", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(401, {})));
  await expect(logout("t")).resolves.toBeUndefined();
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(500, {})));
  await expect(logout("t")).rejects.toThrow("HTTP 500");
});

it("getMe rejects a session response without a CSRF token", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(200, { email: "a@example.com", roles: [] })));
  await expect(getMe()).rejects.toThrow("csrf_token");
});

it("listRequests returns the items of the request page", async () => {
  const r = { id: "1", status: "ACTIVE" };
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(200, { items: [r] })));
  expect(await listRequests()).toEqual([r]);
});

it("listRequests returns null on 401", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => ({ ok: false, status: 401, json: async () => ({}) })));
  expect(await listRequests()).toBeNull();
});

it('getMeta returns null for HTTP, network, and JSON failures', async () => {
  const { getMeta } = await import('./client');
  for (const response of [Promise.resolve(json(500, {})), Promise.resolve({ ok: true, json: async () => { throw new Error('bad JSON'); } })]) {
    vi.stubGlobal('fetch', vi.fn(() => response));
    expect(await getMeta()).toBeNull();
  }
  vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
  expect(await getMeta()).toBeNull();
});
