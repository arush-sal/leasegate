// Same-origin API client. No tokens are stored in the browser; the CSRF token
// comes from /me and lives only in component state.
import type { components, paths } from "./generated/schema";

type Route = keyof paths;
export type Me = components["schemas"]["Me"];
export type LeaseRequest = components["schemas"]["Request"];

const get = (path: Route) =>
  fetch(path, { headers: { Accept: "application/json" }, credentials: "same-origin" });

export async function getMe(): Promise<Me | null> {
  const res = await get("/api/v1/me");
  if (res.status === 401) return null;
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const me = (await res.json()) as Me;
  // Without a CSRF token every write (logout included) would 403; fail loudly instead.
  if (!me.csrf_token) throw new Error("session response has no csrf_token");
  return me;
}

export async function listRequests(): Promise<LeaseRequest[] | null> {
  const res = await get("/api/v1/requests");
  if (res.status === 401) return null;
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = (await res.json()) as components["schemas"]["RequestPage"];
  return body.items;
}

export async function logout(csrf: string): Promise<void> {
  const res = await fetch("/auth/logout", {
    method: "POST",
    headers: { "X-CSRF-Token": csrf },
    credentials: "same-origin",
  });
  if (res.status === 401) return; // session already gone: effectively signed out
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

export type Schemas = components["schemas"];

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly detail: string = "",
  ) {
    super(message);
  }
}

// Generic JSON call. Writes carry the CSRF token and a fresh Idempotency-Key.
export async function api<T>(method: "GET" | "POST", path: string, o: { csrf?: string; body?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method === "POST") {
    headers["Content-Type"] = "application/json";
    headers["Idempotency-Key"] = crypto.randomUUID();
    headers["X-CSRF-Token"] = o.csrf ?? "";
  }
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: o.body === undefined ? undefined : JSON.stringify(o.body),
  });
  if (!res.ok) {
    let code = "";
    let message = `HTTP ${res.status}`;
    let detail = "";
    try {
      const b = (await res.json()) as { code?: string; message?: string; detail?: string };
      code = b.code ?? "";
      detail = b.detail ?? "";
      message = b.message ?? message;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, code, message, detail);
  }
  return (await res.json()) as T;
}

export const qs = (p: Record<string, string | string[] | undefined>) => {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) for (const x of Array.isArray(v) ? v : v === undefined ? [] : [v]) u.append(k, x);
  const s = u.toString();
  return s ? `?${s}` : "";
};

export type Meta = Schemas["Meta"];
export async function getMeta(): Promise<Meta | null> {
  try {
    const res = await fetch('/api/v1/meta', { credentials: 'same-origin' });
    if (!res.ok) return null;
    return await res.json() as Meta;
  } catch { return null; }
}
