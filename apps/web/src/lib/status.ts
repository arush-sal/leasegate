// FLOW-005: labels never claim more than LeaseGate has verified.
const labels: Record<string, string> = {
  ACTIVE: "verified active",
  EXPIRED: "expired, may still be assigned",
  REVOKED: "edge revoked; existing sessions may persist",
  REVOKE_OVERDUE: "revocation overdue",
};

export const statusLabel = (status: string): string => labels[status] ?? status;
