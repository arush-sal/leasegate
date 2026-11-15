# ADR-0009: API surface and authorization (Phase 1 W1)

- Status: Accepted (Phase 1 W1, 2026-11-15)
- Requirements: CORE-004, FLOW-001, FLOW-002, FLOW-004, ID-004, SEC-001, OPA-001..003, TF-001, GATE-006;
  tests T-01, T-02, T-28, T-29, T-31
- Evidence: `internal/api/`, `api/openapi.yaml`, `internal/policy/`, `policies/`, `schemas/`,
  `internal/httpserver/`, `cmd/leasegate/serve.go`, `sql/queries/api_reads.sql`
- Builds on: ADR-0002 (embedded OPA, Go guards), ADR-0008 (schema), ADR-0012 (ownership evidence)

## Decision

1. **Deny by default.** Every `/api/v1/*` route sits behind the session layer (`api.Sessions`, implemented by
   W2's `session.Manager`); only `/health/live` and `/health/ready` are public (`security: []`).
   `/api/v1/version` moved behind the session. `/metrics` is served only on `LEASEGATE_METRICS_ADDR`.
   Until the session manager is wired into `serve`, a deny-all session layer answers 401.
2. **Write pipeline**, in order: session, CSRF (`RequireCSRF` plus `net/http.CrossOriginProtection`), a route
   role (any of; an auditor never writes), the per-actor write budget (`x/time/rate`, 429 + `Retry-After`),
   a required `Idempotency-Key` (1-200 printable ASCII), a 64 KiB body bound (413), and strict JSON decoding
   (`encoding/json/v2`, unknown/miscased/duplicate members and trailing data are 400). A correlation ID
   (`X-Correlation-ID`, echoed when safe) is recorded in every audit event.
3. **One transaction per mutation**: idempotency claim, state transition, `policy_decisions` row, audit
   append(s), outbox message, River `InsertTx` and the stored 202 body commit together. A replay with the same
   key and body returns the identical 202 without re-authorizing; another body is 409
   `IDEMPOTENCY_CONFLICT`. Denials record the decision and a `<action>.denied` audit event on the request,
   grant or (before a request exists) the actor's identity, in their own transaction.
4. **202 Accepted** `{operation_id, status_url, status, request_id?, grant_id?}` for every write. The
   operation is the `idempotency_keys` row; `GET /api/v1/operations/{id}` reports the entity's *current*
   state (grant state when a grant exists). A 202 never claims verified access.
5. **Server-derived scope (T-31).** Callers send `provider`, `edge_key`, `entitlement`, `duration_seconds`,
   `reason` and (admin only) `beneficiary_id`. Canonical parent keys come from `resources`; an unknown edge is
   checked under its own key so the guard reports `OWNERSHIP_UNKNOWN`. Approval re-derives the scope and
   refuses (409) if its hash no longer equals the stored `scope_hash`.
6. **Policy input schema "2"**: adds `actor.groups`, a separate `beneficiary`, and
   `request {id, requester_sub, beneficiary_sub, required_approvers, requested_duration_seconds}`.
   `policy.Load` rejects a bundle whose `data.leasegate.lib.input_schema_version` is not `policy.SchemaVersion`.
   New actions `approval.approve`, `approval.reject`, `provision.preflight` and entrypoints
   `data.leasegate.approval.decision` and `data.leasegate.provision.decision`. Decision IDs are UUIDv7
   (`policy_decisions.id` is a uuid), replacing ADR-0002's `crypto/rand.Text`.
7. **Go hard checks independent of OPA**: a beneficiary other than the actor needs a fresh admin role
   (ID-004, `ErrOnBehalfRequiresAdmin`); an approver who is the requester or beneficiary needs
   `self_approver` (T-28, `ErrSelfApproval`); an approved duration must be in (0, decision max] and the
   approval policy caps it at the requested duration (approvers shorten, never lengthen); a rejection needs a
   non-blank reason (FLOW-002, 400 before evaluation); a stale request/grant version or an illegal transition
   is 409 before evaluation; emergency grants keep the guard's admin + reason + 3600 s checks (T-29).
   `AuthorizeProvision` (worker preflight) re-runs the guard and current policy on the request-time role
   snapshot, without the role-age check (phase-1-plan risk 2).
8. **Approver authority** (Rego): the `approver` role plus a group in `required_approvers`, or being named
   as `user:<google_sub>`. The admin role alone does not approve.
9. **Error mapping** (joined errors, most specific first): protected > ownership unknown/stale/scope mismatch
   (403) > `ALREADY_HAS_ACCESS` / `REVOKE_UNSAFE` (409) > `POLICY_EVALUATION_ERROR` (503) >
   `NOT_AUTHORIZED` (403) > `INVALID_REQUEST` (400) > `POLICY_DENIED` (403). `INTERNAL_ERROR` (500) is the
   only code outside the spec 10 taxonomy; its message is never the internal error text.
10. **Visibility**: requesters see requests/grants where they are requester or beneficiary; approvers, admins
    and auditors see all. The audit log is auditor/admin only, newest first, `before` id cursor (ids are
    UUIDv7). Hidden entities are 404, not 403.
11. **Cancel and surrender** are pure privilege reductions with no policy decision. Cancelling an approved
    request cancels a PLANNED/PREFLIGHT/BLOCKED grant or rolls back an INVITED/VERIFYING one (revoke job); a
    provisioning or active grant is 409 (surrender instead). Admin early revoke goes through
    `data.leasegate.admin.decision` and the guard and records `early_revoked_*`.

## Consequences and open items

- `request.created` is an outbox topic in addition to ADR-0008's four (portal notification of pending
  requests); the W3 dispatcher must route it.
- The write budget is per process and its map is never pruned (`ponytail:` note); idempotency rows are kept
  past `expires_at` and still replay (no sweeper yet).
- `session.Principal.Actor()` (W2) should copy `Groups`; the API sets it itself until then.
- The worker must call `AuthorizeProvision` in preflight (W3 swaps its fake authorizer at rebase).
