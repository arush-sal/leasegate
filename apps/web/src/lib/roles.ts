import type { Me } from "@/api/client";

// UI capabilities from server roles. The server enforces all of this; the UI only hides what would be refused.
export function rolesOf(roles: Me["roles"]) {
  const auditor = roles.includes("auditor");
  const selfApprover = !auditor && roles.includes("self_approver");
  return {
    admin: !auditor && roles.includes("admin"),
    auditor,
    approver: selfApprover || (!auditor && roles.includes("approver")),
    selfApprover,
    requester: !auditor,
  };
}
export type Roles = ReturnType<typeof rolesOf>;
