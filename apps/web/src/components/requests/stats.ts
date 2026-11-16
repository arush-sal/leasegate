import type { LeaseRequest, Schemas } from '@/api/client';

/** Counts only server-visible evidence. Deadlines are compared against an explicit clock. */
export function requestStats(requests: readonly LeaseRequest[], grants: readonly Schemas['Grant'][], now: number) {
  const possiblyAssigned = new Set(['ACTIVE', 'EXPIRED', 'REVOKING', 'VERIFY_REVOKE']);
  return {
    pending: requests.filter(r => r.status === 'PENDING_APPROVAL').length,
    active: grants.filter(g => g.state === 'ACTIVE').length,
    expiring: grants.filter(g => g.state === 'ACTIVE' && Date.parse(g.expires_at ?? '') > now && Date.parse(g.expires_at ?? '') <= now + 3_600_000).length,
    overdue: grants.filter(g => !g.revoke_verified_at && (g.state === 'REVOKE_OVERDUE' || g.state === 'EXPIRED' || (possiblyAssigned.has(g.state) && Date.parse(g.expires_at ?? '') <= now))).length,
  };
}
