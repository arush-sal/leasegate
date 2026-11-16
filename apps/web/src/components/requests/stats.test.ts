import { describe, expect, it } from 'vitest';
import type { LeaseRequest, Schemas } from '@/api/client';
import { requestStats } from './stats';
import { filterRequests } from './filters';
const now = Date.parse('2026-11-16T12:00:00Z');
const request = (status: string, id = status, edge_key = 'aws/dev') => ({ id, status, edge_key }) as LeaseRequest;
const grant = (state: string, seconds?: number, extra = {}) => ({ state, ...(seconds === undefined ? {} : { expires_at: new Date(now + seconds * 1000).toISOString() }), ...extra }) as Schemas['Grant'];
describe('dashboard totals', () => {
  it('renders honest zero totals for empty data', () => {
    expect(requestStats([], [], now)).toEqual({ pending: 0, active: 0, expiring: 0, overdue: 0 });
  });
  it('counts visible pending requests and the one-hour expiry boundary', () => {
    expect(requestStats([request('PENDING_APPROVAL'), request('APPROVED')], [grant('ACTIVE', 1), grant('ACTIVE', 3600), grant('ACTIVE', 3601), grant('ACTIVE', 0), grant('REVOKED', 100)], now)).toEqual({ pending: 1, active: 4, expiring: 2, overdue: 1 });
  });
  it('counts overdue only once and excludes verified revocations and terminal states', () => {
    expect(requestStats([], [grant('REVOKE_OVERDUE', -1), grant('EXPIRED', -1), grant('REVOKING', -1), grant('VERIFY_REVOKE', -1), grant('REVOKED', -1), grant('RELEASED', -1), grant('CANCELLED', -1), grant('ACTIVE', -1, { revoke_verified_at: '2026-11-16T11:00:00Z' }), grant('ACTIVE', undefined)], now).overdue).toBe(4);
  });
  it('uses an explicit expired state even when the optional deadline is absent', () => {
    expect(requestStats([], [grant('EXPIRED')], now).overdue).toBe(1);
  });
  it('does not treat missing or invalid deadlines as expiring', () => {
    expect(requestStats([], [grant('ACTIVE'), grant('ACTIVE', undefined, { expires_at: 'invalid' })], now).expiring).toBe(0);
  });
});
describe('request filters', () => {
  const rows = [request('PENDING_APPROVAL', 'R-1'), request('PROVISIONING', 'R-2'), request('ACTIVE', 'R-3', 'github/team'), request('REVOKE_OVERDUE', 'R-4'), request('REVOKED', 'R-5'), request('REJECTED', 'R-6')];
  it('groups pending, active and closed requests without mutating input', () => {
    expect(filterRequests(rows, 'All', '')).toEqual(rows);
    expect(filterRequests(rows, 'Pending', '').map(r => r.id)).toEqual(['R-1', 'R-2']);
    expect(filterRequests(rows, 'Active', '').map(r => r.id)).toEqual(['R-3', 'R-4']);
    expect(filterRequests(rows, 'Closed', '').map(r => r.id)).toEqual(['R-5', 'R-6']);
    expect(rows).toHaveLength(6);
  });
  it('includes approved requests in the active lifecycle group', () => {
    expect(filterRequests([request('APPROVED')], 'Active', '')).toHaveLength(1);
  });
  it('combines status with case-insensitive id or edge search', () => {
    expect(filterRequests(rows, 'All', '  GITHUB/TEAM ')).toEqual([rows[2]]);
    expect(filterRequests(rows, 'Pending', 'r-1')).toEqual([rows[0]]);
    expect(filterRequests(rows, 'Closed', 'r-1')).toEqual([]);
  });
});
