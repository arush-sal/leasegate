import type { LeaseRequest, Schemas } from "@/api/client";
import { formatDuration } from "@/lib/time";

// One point on a request or grant timeline. "current" is the live stage; "problem" is where it stopped or went wrong;
// "skipped" is a stage the lifecycle passed without reaching (e.g. rolled back before verified activation).
export type StepState = "done" | "current" | "upcoming" | "problem" | "skipped";
export type Step = { key: string; label: string; at?: string; detail?: string; state: StepState };

const before = (iso: string | undefined, now: number) => !!iso && Date.parse(iso) <= now;
export const secondsLeft = (iso: string, now: number) => Math.max(0, Math.ceil((Date.parse(iso) - now) / 1000));

// FLOW-005 grant lifecycle: planned -> applied -> verified active -> expiry -> revoked. Labels never claim more
// than LeaseGate verified (expiry does not mean removed; revoked does not end existing sessions).
export function grantSteps(g: Schemas["Grant"], now = Date.now()): Step[] {
  const s = g.state;
  const early = ["PLANNED", "PREFLIGHT", "PROVISIONING", "INVITED"].includes(s) || (s === "BLOCKED" && !g.activated_at);
  const ending = ["REVOKING", "VERIFY_REVOKE", "REVOKED", "REVOKE_OVERDUE", "RELEASED"].includes(s);
  const steps: Step[] = [
    { key: "planned", label: "Planned", at: g.created_at, state: "done" },
    s === "INVITED"
      ? { key: "applied", label: "Invitation pending", at: g.invitation_deadline, detail: "Not active until accepted and verified", state: "current" }
      : { key: "applied", label: "Applied", state: early ? "current" : "done" },
    // Only activated_at proves verified activation; an ended grant without it was rolled back before activating.
    !g.activated_at && (ending || s === "EXPIRED")
      ? { key: "active", label: "Never activated", detail: "Rolled back before access was verified active", state: "skipped" }
      : { key: "active", label: "Verified active", at: g.activated_at, state: s === "VERIFYING" || s === "ACTIVE" ? "current" : g.activated_at ? "done" : "upcoming" },
    g.early_revoked_at
      ? { key: "expiry", label: "Early revocation requested", at: g.early_revoked_at, detail: g.early_revoke_reason, state: "done" }
      : { key: "expiry", label: "Expiry deadline", at: g.expires_at, detail: s === "EXPIRED" ? "Edge may still be assigned" : undefined, state: s === "EXPIRED" ? "current" : ending || before(g.expires_at, now) ? "done" : "upcoming" },
    s === "REVOKE_OVERDUE"
      ? { key: "revoked", label: "Revocation overdue", at: g.overdue_at, detail: "The provider edge may still be assigned", state: "problem" }
      : s === "RELEASED"
        ? { key: "revoked", label: "Released", at: g.updated_at, detail: "Other grants still hold this edge", state: "done" }
        : { key: "revoked", label: "Edge revoked; existing sessions may persist", at: g.revoke_verified_at, state: g.revoke_verified_at || s === "REVOKED" ? "done" : s === "REVOKING" || s === "VERIFY_REVOKE" ? "current" : "upcoming" },
  ];
  if (s === "BLOCKED") {
    const i = steps.findIndex((x) => x.state !== "done");
    if (i >= 0) steps[i] = { ...steps[i], state: "problem", detail: g.reason_code };
  }
  return steps;
}

// States the worker is still moving (the detail page polls these); ACTIVE, REVOKED, RELEASED, BLOCKED and CANCELLED rest.
export const grantPending = (state: string) => !["ACTIVE", "REVOKED", "RELEASED", "BLOCKED", "CANCELLED"].includes(state);

export function requestSteps(r: LeaseRequest): Step[] {
  const steps: Step[] = [{ key: "submitted", label: "Submitted", at: r.created_at, detail: r.source_channel ? `Via ${r.source_channel}` : undefined, state: "done" }];
  const a = r.approval;
  if (a?.decision === "APPROVE") {
    const detail = [a.approved_duration_seconds ? `For ${formatDuration(a.approved_duration_seconds)}` : "", a.broader_scope_acknowledged ? "broader scope acknowledged" : ""].filter(Boolean).join("; ");
    steps.push({ key: "decision", label: "Approved", at: a.decided_at, detail: detail || undefined, state: "done" });
  } else if (a?.decision === "REJECT") {
    steps.push({ key: "decision", label: "Rejected", at: a.decided_at, state: "problem" }); // the reason is shown in the page banner
  }
  if (r.status === "PENDING_APPROVAL") steps.push({ key: "waiting", label: "Awaiting approver", detail: r.approval_expires_at ? "Times out at the approval deadline" : undefined, state: "current" });
  if (r.status === "TIMED_OUT") steps.push({ key: "end", label: "Timed out", at: r.approval_expires_at ?? r.updated_at, state: "problem" });
  if (r.status === "CANCELLED") steps.push({ key: "end", label: "Cancelled", at: r.updated_at, state: "done" });
  if (r.status === "BLOCKED") steps.push({ key: "end", label: "Blocked", at: r.updated_at, detail: r.status_reason, state: "problem" });
  if (r.grant_id) steps.push({ key: "grant", label: "Grant created", state: "done" });
  return steps;
}

// The audit API returns newest first; a timeline reads oldest first.
export function auditSteps(events: Schemas["AuditEvent"][]): Step[] {
  return [...events].sort((x, y) => x.seq - y.seq).map((e) => {
    const action = e.action.replaceAll(/[._]/g, " ");
    return { key: e.id, label: action.charAt(0).toUpperCase() + action.slice(1), at: e.occurred_at, detail: [e.actor_kind, e.reason].filter(Boolean).join(": "), state: "done" };
  });
}

const HOUR = 3_600_000;
export function approvalStats(items: LeaseRequest[], now = Date.now()) {
  return {
    pending: items.length,
    dueSoon: items.filter((r) => r.approval_expires_at && Date.parse(r.approval_expires_at) - now < HOUR).length,
    emergency: items.filter((r) => r.emergency).length,
  };
}
export function grantStats(items: Schemas["Grant"][], now = Date.now()) {
  const active = items.filter((g) => g.state === "ACTIVE");
  return {
    active: active.length,
    expiringSoon: active.filter((g) => g.expires_at && Date.parse(g.expires_at) - now < HOUR).length,
    overdue: items.filter((g) => g.state === "REVOKE_OVERDUE").length,
  };
}
