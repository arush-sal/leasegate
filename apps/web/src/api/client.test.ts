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

it("listRequests accepts a bare array or an items envelope", async () => {
  const r = { id: "1", status: "ACTIVE" };
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(200, [r])));
  expect(await listRequests()).toEqual([r]);
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(200, { items: [r] })));
  expect(await listRequests()).toEqual([r]);
});
