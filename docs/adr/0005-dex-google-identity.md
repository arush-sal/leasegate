# ADR-0005: Dex as OIDC broker; LeaseGate verifies groups itself

- Status: Accepted (owner, 2026-11-29) (was Proposed: Phase 0 spike, workstream D)
- Requirements: ID-001, ID-002, ID-003, GATE-005 (mock part only; real-tenant part stays PENDING)

## Decision

1. Dex (pinned `ghcr.io/dexidp/dex:v2.46.1`, digest
   `sha256:65b72ca0f4b0bf6d4ada84ec21da8851782563404ac7b8f926923d27ceced9ab`) is the single
   OIDC issuer for LeaseGate. Dex federates to Google Workspace with its `google` connector.
2. LeaseGate (`internal/auth/oidc`) is a confidential OIDC client: auth code + PKCE S256 +
   `state` + `nonce`. It verifies issuer, audience, signature (JWKS), expiry, nonce, and
   requires `email_verified=true`, `email`, `sub`. It uses `github.com/coreos/go-oidc/v3`
   v3.21.0 and `golang.org/x/oauth2` v0.38.0.
3. Authorization (`internal/auth/policy`) is independent Go code. The token's `groups` claim is
   never read (the Identity type has no groups field). Group membership comes only from an
   injected `GroupVerifier`; the production implementation (Phase 1) is Admin SDK Directory
   `members.hasMember`, scope `https://www.googleapis.com/auth/admin.directory.group.member.readonly`,
   service account with domain-wide delegation impersonating a Groups Reader admin.
4. GitHub identity linking is a separate user-authenticated flow, out of Phase 0.

## Dex Google connector: maturity and limits (checked 2026-11-15)

- Upstream status is `alpha` (backward-incompatible changes possible). Pin by digest, re-test on upgrade.
- Google ID tokens carry no groups claim. Dex only fills `groups` when `serviceAccountFilePath` +
  `domainToAdminEmail` are set; otherwise groups are silently empty. Dex uses
  `admin.directory.group.readonly` (a different, broader scope than ours) and only that scope may be delegated to that service account.
- Dex `hostedDomains` checks Google's `hd` claim in the connector, but (v2.46.1 `connector/google/google.go`)
  does NOT forward `hd` into the Dex ID token. LeaseGate therefore cannot see `hd`; `Identity.HostedDomain`
  is empty with Dex and `RequireHD` must stay false. Domain restriction = Dex `hostedDomains` (upstream, authoritative for `hd`)
  AND LeaseGate's own email-domain allowlist (defense in depth). Include alias domains in `AllowedDomains` if used.
- Dex emits `federated_claims` (connector_id, user_id) only when scope `federated:id` is requested; the client does so by default.
- Dex advertises PKCE `plain` as well as `S256`; the client only ever sends S256.
- Dex has no config dry-run flag. Validation method: `dex serve` opens all connectors at startup and exits
  non-zero on bad connector config (verified: missing service-account file yields
  `failed to open all connectors`; with a throwaway SA file it starts and serves discovery).

## Subject stability (ID-003)

Dex `sub` is base64url of a protobuf `{user_id: <upstream sub>, conn_id: <connector id>}`.
It is stable only while the connector `id` (`google`) never changes; renaming it changes every
user's `sub`. LeaseGate stores `(issuer, sub)` as the immutable key plus `federated_claims.user_id`
(Google's numeric sub) so a connector rename or issuer move can be remapped under review.
Never key identity on email.

## Fail-closed rules

- Any verification failure returns no Identity.
- Admin/approver: by email allowlist (no lookup needed) OR verified group. Group privilege requires
  a successful lookup within `CacheTTL` (default 60s); lookup error or stale entry means no privilege. Never served stale.
- Basic requester login: email allowlist (no lookup) or verified group. On lookup error a previous
  successful answer younger than `StaleGrace` is used (so a directory outage does not lock out
  everyone); otherwise deny. `StaleGrace=0` disables this.
- Empty `AllowedUsers` and `AllowedGroups` deny every requester login (ID-001). Domain-only login
  requires the explicit opt-in `AllowAnyDomainUser=true` (default false); turning it on relaxes ID-001
  and needs owner approval. Admin/approver allowlists still grant access, as explicit allows.
- Requester access is evaluated for privileged users too, so a group admin who is also in a requester
  group keeps basic login (not admin) within `StaleGrace` during a directory outage.
- Emails and `hd` must be printable ASCII (no spaces, no bytes >= 0x80); only ASCII is case-folded and
  list matching is exact after that, so Unicode look-alikes (U+212A Kelvin sign, U+017F long s) never
  fold onto an allowlisted address or a group lookup key.
- `Complete` rejects an `AuthRequest` with an empty `State`, `Nonce` or `Verifier` before any network call.
- Privileges are re-evaluated at decision time, not only at login: `policy.Authorizer.Authorize`
  denies emergency and admin actions with `ErrRoleStale` unless `Actor.GroupsVerifiedAt` is
  non-zero, not in the future and at most `MaxRoleAge` old (default 5 min); requester actions do
  not check it. Re-running the group lookup to refresh `GroupsVerifiedAt` belongs to the session
  layer, which Phase 0 does not implement.

## Session design (not implemented in Phase 0)

Server-side session (PostgreSQL), opaque random ID in a cookie: `HttpOnly`, `Secure`, `SameSite=Lax`,
`__Host-` prefix, Path=/. No ID/access/refresh tokens in the browser or localStorage; the ID token is
discarded after Identity extraction. CSRF: per-session token on state-changing requests plus
Origin/Content-Type checks. Rotate session ID on login and on privilege change; short idle TTL and
absolute TTL. The in-flight `AuthRequest` (state, nonce, verifier) is stored server-side keyed by a
short-lived pre-login cookie and deleted on use.

## Evidence

Mock issuer table tests (`internal/auth/oidc`, `internal/auth/policy`); real Dex smoke
(`go test -tags dexsmoke`) with `tests/fixtures/dex/config.yaml` (image pinned by digest in the run command) on 127.0.0.1:5556: full code flow via the static
password connector returned subject (Dex-encoded), email, connector `local`, upstream id. (The smoke test
checks `oidc` only; `local` is never an allowed connector for `policy`.)
Sample `deploy/examples/dex/google-connector.yaml` has placeholders only.

## Open items

Real Google tenant checks (groups via `hasMember`, DWD, refresh behavior) remain GATE-005 PENDING owner authorization.
