# ADR-0020: GitHub org approval, identity proof and access review

- Status: Accepted (owner, 2026-11-29) (was Proposed: Phase 4 Workstream B; owner to accept)
- Requirements: GH-002, GH-005, GH-006, GH-012, GH-013, GH-014, GH-023

## Decision

Org discovery creates pending scopes. Admin approval updates that row only when
installation_id equals its discovered external_id. Approval requires validated
OrgConfig and the protect tag. An unknown org cannot be registered. No schema
change or migration is needed beyond frozen migration 00012. Org listings keep
approved orgs in items and expose discovered pending orgs to admins through an
additive pending collection, since a pending org has no approved configuration.

GitHub identity linking uses the App's OAuth client, independently of worker App
credentials. A narrow Linker interface exposes only authorize URL construction
and code-to-user proof. It exchanges the code with PKCE S256 and calls GET /user;
the OAuth token never leaves the client, is never logged or persisted, and is
discarded after that call. Redirects are refused and upstream errors are redacted.
No additional OAuth scopes are requested.

Each authorization uses independent random 32-byte state and verifier values.
Only the SHA-256 of state is stored, with the caller identity, verifier and a
10-minute expiry. Completion deletes a valid state for that caller before the
exchange; failures also consume it. The mapping and identity.github_linked audit
commit atomically. Another caller cannot consume the state, and active principal
uniqueness prevents the same GitHub account being linked elsewhere. Completion
uses the existing CSRF and idempotency middleware. Authorize responses use no-store
and the actor rate limit. GitHub linking configuration is loaded by the API
constructor through internal/config because command wiring is outside this
workstream. Absent or incomplete configuration leaves the feature unavailable.
Custom endpoints require dev mode and loopback URLs.

Request and approval both check the canonical edge and entitlement, active
beneficiary mapping, approved org, discovered repo/team and OrgConfig allowlists.
Temporary teams require explicit enablement. IdP-synced teams are forbidden;
unknown team sync status and unreadable team scope fail closed. All permissions
in the discovered team scope must pass the org configuration, including inherited
ancestor repositories. Every requested repo must be reachable through that team.
Teams always require discovered active org membership. A non-member collaborator
requires allow_outside_collaborators; LeaseGate never sends org invitations.
Unverified membership is never treated as proof of membership.

The review reports requested repos, computed team scope and informational
warnings. Only TEAM_EXTRA_REPOS requires acknowledgment of the exact current
digest. Lists are sorted before hashing; warnings and permissions are bound into
the digest. Approval records the reviewed scope and digest in the audit event.
Existing edges and invitations are disclosed and never claimed by this API.
Ownership, freshness and admin selection remain enforced by the independent Go
guard (ADR-0012); these checks do not confer mutation ownership.

Policy input schema 5 adds entitlement.github.repos. Rego accepts only the three
frozen GitHub entitlement kinds, with repository permissions bounded by
limits.allowed_github_permissions. Maintain stays disabled in default data; admin
and custom roles remain forbidden. Existing-team membership uses the member role
and an explicit repo list. A normal authorized approver can approve temporary
teams (GH-013). GH-016 overrides are deferred.

Drift listing is available to admins and auditors. Review is an admin
configuration-policy operation, with a locked drift row and an audit event on
that drift event's chain. Review never restores or removes access. Grant reads
expose the latest recorded invitation deadline from invites.

## Validation and limits

OAuth HTTP tests use httptest, and API integration tests use the integration
build tag and the repository PostgreSQL harness. No real GitHub network, tokens,
org invitations or provider writes are used. Integration tests require the
separate repository database environment; writing them does not establish a
successful sandbox or provider gate. Worker review binding and live provider
behavior belong to Workstream A.
