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
