import { vi } from "vitest";

export const json = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body });

// Routes match "METHOD path" (query string ignored); returns the fetch mock so tests can inspect calls.
export function stub(routes: Record<string, unknown | ((body: unknown) => unknown)>) {
  const f = vi.fn(async (url: string, init?: { method?: string; body?: string }) => {
    const key = `${init?.method ?? "GET"} ${url.split("?")[0]}`;
    const r = routes[key];
    if (r === undefined) return json(404, { code: "NOT_FOUND", message: key });
    return typeof r === "function" ? (r as (b: unknown) => unknown)(init?.body ? JSON.parse(init.body) : undefined) : r;
  });
  vi.stubGlobal("fetch", f);
  return f;
}

export const posted = (f: ReturnType<typeof stub>, key: string) => {
  const c = f.mock.calls.find(([u, i]) => `${i?.method ?? "GET"} ${u.split("?")[0]}` === key);
  return c ? { body: JSON.parse(c[1]!.body ?? "null"), headers: c[1] as unknown as { headers: Record<string, string> } } : undefined;
};

// jsdom has no showModal/close; mimic the open attribute so dialog content is accessible.
export function stubDialog() {
  const p = HTMLDialogElement.prototype;
  p.showModal = function (this: HTMLDialogElement) { this.open = true; };
  p.close = function (this: HTMLDialogElement) { this.open = false; this.dispatchEvent(new Event("close")); };
}
