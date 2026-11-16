import { expect, it } from "vitest";
import type { LeaseRequest, Schemas } from "@/api/client";
import { approvalStats, auditSteps, grantPending, grantStats, grantSteps, requestSteps, secondsLeft } from "./events";

const now = Date.parse("2026-11-16T12:00:00Z");
const grant = (g: Partial<Schemas["Grant"]>) => ({ id: "g", state: "PLANNED", created_at: "2026-11-16T10:00:00Z", ...g }) as Schemas["Grant"];
const states = (g: Partial<Schemas["Grant"]>) => grantSteps(grant(g), now).map((s) => `${s.key}:${s.state}`);

it("grant steps follow planned -> applied -> verified active -> expiry -> revoked", () => {
  expect(states({ state: "PROVISIONING" })).toEqual(["planned:done", "applied:current", "active:upcoming", "expiry:upcoming", "revoked:upcoming"]);
  expect(states({ state: "VERIFYING" })).toEqual(["planned:done", "applied:done", "active:current", "expiry:upcoming", "revoked:upcoming"]);
  expect(states({ state: "ACTIVE", activated_at: "2026-11-16T10:01:00Z", expires_at: "2026-11-16T13:00:00Z" })).toEqual(["planned:done", "applied:done", "active:current", "expiry:upcoming", "revoked:upcoming"]);
  expect(states({ state: "EXPIRED", activated_at: "x", expires_at: "2026-11-16T11:00:00Z" })).toEqual(["planned:done", "applied:done", "active:done", "expiry:current", "revoked:upcoming"]);
  expect(states({ state: "VERIFY_REVOKE", activated_at: "x", expires_at: "2026-11-16T11:00:00Z" })).toEqual(["planned:done", "applied:done", "active:done", "expiry:done", "revoked:current"]);
  expect(states({ state: "REVOKED", activated_at: "x", expires_at: "y", revoke_verified_at: "2026-11-16T11:05:00Z" })).toEqual(["planned:done", "applied:done", "active:done", "expiry:done", "revoked:done"]);
});

it("grant steps use honest labels for invitations, early revocation, overdue and blocked", () => {
  const invited = grantSteps(grant({ state: "INVITED", invitation_deadline: "2026-11-20T00:00:00Z" }), now);
  expect(invited[1]).toMatchObject({ label: "Invitation pending", at: "2026-11-20T00:00:00Z", state: "current" });
  expect(invited[2].label).toBe("Verified active");
  const early = grantSteps(grant({ state: "REVOKING", activated_at: "x", early_revoked_at: "2026-11-16T11:30:00Z" }), now);
  expect(early[3]).toMatchObject({ label: "Early revocation requested", at: "2026-11-16T11:30:00Z", state: "done" });
  const overdue = grantSteps(grant({ state: "REVOKE_OVERDUE", activated_at: "x", expires_at: "y", overdue_at: "2026-11-16T11:50:00Z" }), now);
  expect(overdue[4]).toMatchObject({ label: "Revocation overdue", at: "2026-11-16T11:50:00Z", state: "problem" });
  expect(grantSteps(grant({ state: "REVOKED", revoke_verified_at: "z" }), now)[4].label).toBe("Edge revoked; existing sessions may persist");
  expect(states({ state: "BLOCKED" })).toEqual(["planned:done", "applied:problem", "active:upcoming", "expiry:upcoming", "revoked:upcoming"]);
});

it("grant steps never claim verified activation without activated_at (rollback is explicit)", () => {
  for (const state of ["REVOKED", "VERIFY_REVOKE", "REVOKING", "REVOKE_OVERDUE", "RELEASED", "EXPIRED"] as const) {
    const [, applied, active] = grantSteps(grant({ state, invitation_deadline: "2026-11-15T00:00:00Z" }), now);
    expect(active).toMatchObject({ label: "Never activated", state: "skipped" });
    expect(applied.state).toBe("done");
  }
  expect(grantSteps(grant({ state: "REVOKED", activated_at: "2026-11-16T10:01:00Z" }), now)[2]).toMatchObject({ label: "Verified active", state: "done" });
});

const req = (r: Partial<LeaseRequest>) => ({ id: "r", status: "PENDING_APPROVAL", created_at: "2026-11-16T11:00:00Z", source_channel: "web", ...r }) as LeaseRequest;

it("request steps narrate submission, decision and outcome", () => {
  expect(requestSteps(req({})).map((s) => `${s.label}:${s.state}`)).toEqual(["Submitted:done", "Awaiting approver:current"]);
  const approved = requestSteps(req({ status: "APPROVED", grant_id: "g1", approval: { decision: "APPROVE", approver_id: "a", approved_duration_seconds: 3600, policy_revision: "p", decided_at: "2026-11-16T11:10:00Z", broader_scope_acknowledged: true } }));
  expect(approved.map((s) => s.label)).toEqual(["Submitted", "Approved", "Grant created"]);
  expect(approved[1]).toMatchObject({ at: "2026-11-16T11:10:00Z", detail: "For 1h; broader scope acknowledged" });
  const rejected = requestSteps(req({ status: "REJECTED", approval: { decision: "REJECT", approver_id: "a", rejection_reason: "too broad", policy_revision: "p", decided_at: "t" } }));
  expect(rejected[1]).toMatchObject({ label: "Rejected", state: "problem" });
  expect(requestSteps(req({ status: "TIMED_OUT", approval_expires_at: "d" }))[1]).toMatchObject({ label: "Timed out", at: "d", state: "problem" });
  expect(requestSteps(req({ status: "CANCELLED", updated_at: "u" }))[1]).toMatchObject({ label: "Cancelled", at: "u" });
  expect(requestSteps(req({ status: "BLOCKED", status_reason: "PROTECTED" }))[1]).toMatchObject({ label: "Blocked", detail: "PROTECTED", state: "problem" });
});

it("audit events become an oldest-first timeline", () => {
  const steps = auditSteps([
    { id: "2", seq: 2, action: "request.approved", reason: "", actor_kind: "user", occurred_at: "t2" },
    { id: "1", seq: 1, action: "request.created", reason: "debug", actor_kind: "user", occurred_at: "t1" },
  ] as Schemas["AuditEvent"][]);
  expect(steps.map((s) => [s.label, s.at, s.detail])).toEqual([["Request created", "t1", "user: debug"], ["Request approved", "t2", "user"]]);
});

it("stats count from the current page", () => {
  const soon = new Date(now + 600_000).toISOString();
  expect(approvalStats([req({ approval_expires_at: soon }), req({ emergency: true }), req({ approval_expires_at: new Date(now + 7_200_000).toISOString() })], now)).toEqual({ pending: 3, dueSoon: 1, emergency: 1 });
  expect(grantStats([grant({ state: "ACTIVE", expires_at: soon }), grant({ state: "ACTIVE" }), grant({ state: "REVOKE_OVERDUE" }), grant({ state: "REVOKED" })], now)).toEqual({ active: 2, expiringSoon: 1, overdue: 1 });
  expect(secondsLeft("2026-11-16T12:01:00.5Z", now)).toBe(61);
  expect(secondsLeft("2026-11-16T11:00:00Z", now)).toBe(0);
});

it("grantPending is true only while a lifecycle operation is still moving", () => {
  for (const s of ["PLANNED", "PREFLIGHT", "PROVISIONING", "INVITED", "VERIFYING", "EXPIRED", "REVOKING", "VERIFY_REVOKE", "REVOKE_OVERDUE"]) expect(grantPending(s)).toBe(true);
  for (const s of ["ACTIVE", "REVOKED", "RELEASED", "BLOCKED", "CANCELLED"]) expect(grantPending(s)).toBe(false);
});
