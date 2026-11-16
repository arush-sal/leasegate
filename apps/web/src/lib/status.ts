// FLOW-005: labels never claim more than LeaseGate has verified.
const labels: Record<string, string> = {
  ACTIVE: "verified active",
  EXPIRED: "expired, may still be assigned",
  REVOKED: "edge revoked; existing sessions may persist",
  REVOKE_OVERDUE: "revocation overdue",
};

const humanize = (s: string) => s.charAt(0) + s.slice(1).toLowerCase().replaceAll("_", " ");
export const statusLabel = (status: string): string => labels[status] ?? humanize(status);

// Badge tone for request and grant states: pending amber, active green, expired/revoking orange,
// revoked/closed slate, blocked/rejected/overdue red, in-flight indigo.
export type Tone = "pending" | "success" | "caution" | "neutral" | "danger" | "info";
const tones: Record<string, Tone> = {
  PENDING_APPROVAL: "pending", INVITED: "pending",
  ACTIVE: "success",
  APPROVED: "info", PLANNED: "info", PREFLIGHT: "info", PROVISIONING: "info", VERIFYING: "info",
  EXPIRED: "caution", REVOKING: "caution", VERIFY_REVOKE: "caution",
  BLOCKED: "danger", REJECTED: "danger", REVOKE_OVERDUE: "danger",
};
export const statusTone = (status: string): Tone => tones[status] ?? "neutral";
