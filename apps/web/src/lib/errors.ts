import { ApiError } from '@/api/client';

const messages: Record<string, string> = {
  NOT_AUTHORIZED: 'Sign in with an account authorized for this action.',
  POLICY_DENIED: 'Access policy does not permit this action.',
  PROTECTED_TERRAFORM: 'This resource, or a parent such as its cluster or account, carries the scope\'s protect tag, so LeaseGate will not change it. Ask an administrator.',
  APPROVAL_PENDING: 'This request still needs approval.',
  INVITATION_PENDING: 'Accept the provider invitation before access can be verified.',
  PROVIDER_UNAVAILABLE: 'The provider or feature is temporarily unavailable. Try again later.',
  CONCURRENT_STATE_CHANGED: 'This item changed. Refresh and review it again.',
  REVOKE_UNSAFE: 'Access cannot be safely revoked automatically. Ask an administrator to investigate.',
  REVOKE_OVERDUE: 'Revocation is overdue. The provider edge may still be assigned.',
  POLICY_EVALUATION_ERROR: 'Policy evaluation is temporarily unavailable. No access change was authorized.',
  OUT_OF_SCOPE: 'This resource is outside the approved scope.',
  IDEMPOTENCY_CONFLICT: 'This submission conflicts with an earlier operation. Refresh before trying again.',
  INTERNAL_ERROR: 'The service could not complete this action. Try again later.',
  UNAVAILABLE: 'This feature is temporarily unavailable. Try again later.',
  NOT_CONFIGURED: 'Not enabled in this deployment.',
  NOT_IMPLEMENTED: 'This feature is not available yet.',
  SERVICE_UNAVAILABLE: 'This feature is temporarily unavailable. Try again later.',
  EXTERNAL_PREREQUISITE: 'An external prerequisite blocks access: check provider organization membership, invitation acceptance or identity setup with an administrator.',
  BROADER_SCOPE_REQUIRES_ACK: 'The review changed; review changed scope and acknowledge it again.',
  SCOPE_CONFLICT: 'The resource scope changed. A new approval is required.',
  STALE_VERSION: 'This item changed. Refresh and try again.',
  CONFLICT: 'This item changed or conflicts with existing access. Refresh and try again.',
  FORBIDDEN: 'You do not have permission for this action.',
  UNAUTHENTICATED: 'Your session expired. Sign in again.',
  NOT_FOUND: 'This item could not be found.',
  INVALID_REQUEST: 'Check the request fields and try again.',
  RATE_LIMITED: 'Too many requests. Try again later.',
  PROTECTED: 'This resource is protected and cannot be provisioned.',
  ALREADY_HAS_ACCESS: 'Access already exists outside this grant.',
  OWNERSHIP_UNKNOWN: 'Ownership could not be verified. Ask an administrator to investigate.',
};
export function reasonText(code: string) {
  return `${code}: ${messages[code.toUpperCase()] ?? 'The action could not proceed. Ask an administrator to check this reason code.'}`;
}
// The server's detail names blocking parent resource keys (safe by construction); never the raw message.
function withDetail(text: string, detail: string) {
  return detail ? `${text} ${detail}.` : text;
}
export function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.code ? withDetail(reasonText(error.code), error.detail) : `HTTP ${error.status}: The request could not be completed. Try again.`;
  return 'Could not reach the service. Try again.';
}
