import { expect, it } from 'vitest';
import { ApiError } from '@/api/client';
import { errorText, reasonText } from './errors';

it.each(['NOT_AUTHORIZED', 'POLICY_DENIED', 'PROTECTED_TERRAFORM', 'OWNERSHIP_UNKNOWN', 'ALREADY_HAS_ACCESS', 'BROADER_SCOPE_REQUIRES_ACK', 'APPROVAL_PENDING', 'EXTERNAL_PREREQUISITE', 'INVITATION_PENDING', 'PROVIDER_UNAVAILABLE', 'CONCURRENT_STATE_CHANGED', 'REVOKE_UNSAFE', 'REVOKE_OVERDUE', 'POLICY_EVALUATION_ERROR', 'OUT_OF_SCOPE', 'INVALID_REQUEST', 'NOT_FOUND', 'RATE_LIMITED', 'IDEMPOTENCY_CONFLICT', 'SCOPE_CONFLICT', 'INTERNAL_ERROR', 'NOT_CONFIGURED'])('maps contract error %s to explanatory text', code => {
  expect(reasonText(code)).toContain(code);
  expect(reasonText(code)).not.toContain('check this reason code');
});
it('does not echo arbitrary backend error messages', () => {
  expect(errorText(new ApiError(503, 'PROVIDER_UNAVAILABLE', 'private backend detail'))).not.toContain('private backend detail');
});
it('explains protect-tag denials without assuming an IaC tool', () => {
  const text = reasonText('PROTECTED_TERRAFORM');
  expect(text.replace('PROTECTED_TERRAFORM', '')).not.toMatch(/terraform/i);
  expect(text).toMatch(/protect tag/i);
  expect(text).toMatch(/parent/i);
});
it('appends the safe parent-naming detail under the reason text', () => {
  const e = new ApiError(403, 'OWNERSHIP_UNKNOWN', 'x', 'parent aws/111122223333 has no MANAGEABLE selection');
  const text = errorText(e);
  expect(text).toContain('OWNERSHIP_UNKNOWN:');
  expect(text).toContain('parent aws/111122223333 has no MANAGEABLE selection');
  expect(text.indexOf('Ownership')).toBeLessThan(text.indexOf('parent aws'));
  expect(errorText(new ApiError(403, 'OWNERSHIP_UNKNOWN', 'x'))).not.toContain('parent');
});
it('does not present an unconfigured feature as an outage', () => {
  expect(reasonText('NOT_CONFIGURED')).toBe('NOT_CONFIGURED: Not enabled in this deployment.');
});
