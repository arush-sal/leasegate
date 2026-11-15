// Same-origin API client. No tokens are stored in the browser; the CSRF token
// comes from /me and lives only in component state.
import type { paths } from "./generated/schema";

type Route = keyof paths;
// ponytail: response shapes are hand-typed until W1 fills in the OpenAPI schemas; then use generated types.
export type Me = { sub: string; email: string; roles: string[]; csrf_token: string };
export type LeaseRequest = { id: string; status: string };

const get = (path: Route) =>
  fetch(path, { headers: { Accept: "application/json" }, credentials: "same-origin" });

export async function getMe(): Promise<Me | null> {
  const res = await get("/api/v1/me");
  if (res.status === 401) return null;
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as Me;
}

export async function listRequests(): Promise<LeaseRequest[]> {
  const res = await get("/api/v1/requests");
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = (await res.json()) as LeaseRequest[] | { items: LeaseRequest[] };
  return Array.isArray(body) ? body : body.items;
}

export async function logout(csrf: string): Promise<void> {
  const res = await fetch("/auth/logout", {
    method: "POST",
    headers: { "X-CSRF-Token": csrf },
    credentials: "same-origin",
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}
