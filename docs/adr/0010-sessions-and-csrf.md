# ADR-0010: Server-side sessions, CSRF and role refresh

- Status: Accepted (Phase 1, workstream W2)
- Requirements: ID-001, ID-002, ID-003
- Supersedes: the session handling sketched in ADR-0005 (Dex, PKCE, `oidc` and the group-verification rules in ADR-0005 stand)

## Decision

1. **Opaque server-side sessions.** After a verified OIDC login the server mints a 256-bit random token. The browser holds the
   token in cookie `__Host-leasegate_session` (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain`). The database keeps
   only `SHA-256(token)` (`sessions.token_hash`). No JWT, no state in the cookie. `InsecureDevCookies` (dev + loopback
   `PublicURL` only, enforced by config validation) drops `Secure` and the `__Host-` prefix so a local http Dex smoke works.
2. **Pre-login state is server-side and single use.** `GET /auth/login` creates an `auth_requests` row (state, nonce, PKCE
   verifier, sanitized `return_to`, 10 minute expiry) keyed by the hash of a random pre-login cookie
   (`__Host-leasegate_login`). The callback deletes the row as it reads it (`DELETE ... RETURNING`), so replay, a wrong state
   and an expired attempt all fail with 400 and a failed attempt cannot be retried.
3. **Session fixation.** The session token is always newly generated after the callback succeeds; the pre-login token is a
   different value and is never accepted as a session. A session cookie sent along with the callback is ignored.
4. **Open redirect.** `return_to` must start with `/` and not `//`, and contain no backslash or control characters; otherwise `/`.
5. **Expiry.** Idle TTL (default 30m, sliding, capped by the absolute expiry) and absolute TTL (default 12h). Logout sets
   `revoked_at`; revoked, expired or disabled-identity sessions answer 401 `NOT_AUTHORIZED` (JSON `{code,message}`).
6. **CSRF.** Unsafe methods go through `http.CrossOriginProtection` (Fetch Metadata and Origin checks; the public origin is
   trusted explicitly) and must carry `X-CSRF-Token`. The token is `base64url(HMAC-SHA256(key=session token, "leasegate-csrf-v1"))`:
   it is bound to the session, never stored in clear (only its hash is in `sessions.csrf_hash`), and the UI reads it from
   `/api/v1/me` (via `Manager.CSRFToken`). Comparison is constant time. GET/HEAD/OPTIONS are exempt and must stay side-effect free.
7. **Roles and groups are session-cached, not trusted forever.** `requester` comes only from the requester allowlist, a requester group or `AllowAnyDomainUser` (admin, approver and auditor can log in without it and do not get it, so an auditor cannot create requests); `admin`,
   `approver`, `auditor` and `self_approver` come from email lists or directory-verified groups (never a token claim).
   Once a session's `groups_verified_at` is older than the policy cache TTL (`Auth.GroupCacheTTL`), the next request re-runs the
   policy for the stored identity. A directory error drops group-derived privileges (fail closed) and keeps the requester role
   only within `GroupStaleGrace`; a user who no longer passes the allow policy has the session revoked. The result is persisted.
   `self_approver` never grants login by itself.
8. **Group directory.** Production uses Admin SDK `members.hasMember` over `net/http` with a domain-wide-delegation service
   account and the single scope `admin.directory.group.member.readonly`. Any non-200 answer (403, 404, 5xx) is an error, never a
   stale yes for privileges. A dev-only static JSON directory exists and is refused when `Env=production`.

## Consequences

- Every authenticated request costs one indexed session lookup and one touch write; acceptable for an internal admin tool.
- Session list/administration endpoints and per-identity "revoke all sessions" are not in Phase 1.
- Cookies are host-scoped (`__Host-`), so LeaseGate must be served from one origin; the UI is same-origin (ADR-0003).
