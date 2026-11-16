import type { LeaseRequest } from '@/api/client';
export const statusGroups = ['All', 'Pending', 'Active', 'Closed'] as const;
export type StatusGroup = typeof statusGroups[number];
const groups = {
  Pending: new Set(['DRAFT', 'PENDING_APPROVAL', 'PLANNED', 'PREFLIGHT', 'PROVISIONING', 'VERIFYING', 'INVITED']),
  Active: new Set(['APPROVED', 'ACTIVE', 'EXPIRED', 'REVOKING', 'VERIFY_REVOKE', 'REVOKE_OVERDUE']),
  Closed: new Set(['REVOKED', 'RELEASED', 'CANCELLED', 'TIMED_OUT', 'REJECTED', 'BLOCKED']),
};
export function filterRequests(rows: readonly LeaseRequest[], group: StatusGroup, search: string) {
  const term = search.trim().toLowerCase();
  return rows.filter(r => (group === 'All' || groups[group].has(r.status)) && (!term || `${r.id} ${r.edge_key}`.toLowerCase().includes(term)));
}
