---
title: "Admin recovery: held revokes, force revoke, end all"
weight: 8
---

## When to use

- A revocation is **held** and needs an operator: `REVOKE_OVERDUE` alerts, a grant with reason `EVIDENCE_STALE`,
  `REVOKE_GUARD_DENIED`, `AMBIGUOUS_OWNERSHIP` or `REVOKE_PERMANENT_FAILURE`, or a revoke job River discarded after its
  last attempt. Reconcile never re-enqueues these on its own.
- Access must end now even though the normal revocation checks hold it (force revoke).
- A person must lose all LeaseGate access at once: offboarding, a compromised account, an incident (end all).

Everything here is in the web UI (grant detail, **Admin > Identities**) and the API. There is no CLI for it. Every action
is admin only, needs a reason, CSRF and an `Idempotency-Key`, is decided by the configuration policy entrypoint
(`config.grant_force_revoke`, `config.grant_retry_revoke`, `config.identity_end_all`, `config.identity_enable`) and is
audited. None of them writes to a provider from the API: revocations are queued for the worker.

## Find held grants

The grant detail page shows **Retry revoke** when the revocation is held (or the grant is `REVOKE_OVERDUE`). Through the
API, `GET /api/v1/grants/{id}` returns `"revoke_held": true` to admins. Read-only SQL:

```sql
BEGIN READ ONLY;
SELECT id, state, reason_code, overdue_at, edge_key FROM grants
WHERE state IN ('EXPIRED', 'REVOKING', 'VERIFY_REVOKE', 'REVOKE_OVERDUE')
  AND (reason_code IN ('EVIDENCE_STALE', 'REVOKE_GUARD_DENIED', 'AMBIGUOUS_OWNERSHIP', 'REVOKE_PERMANENT_FAILURE')
       OR EXISTS (SELECT 1 FROM river_job j WHERE j.kind = 'revoke_grant' AND j.state = 'discarded'
                  AND j.args->>'grant_id' = grants.id::text))
ORDER BY overdue_at NULLS LAST;
COMMIT;
```

## Retry a held revocation

Fix the cause first, then retry. The retry runs the **normal** checks; nothing is overridden.

| Hold | Fix before retrying |
| --- | --- |
| `EVIDENCE_STALE` | Rediscover the scope so the parents' evidence is fresh again. |
| `REVOKE_GUARD_DENIED` | A protect tag, an `EXCLUDED` selection or missing evidence on a parent. If the tag is meant to stay, use force revoke. |
| `AMBIGUOUS_OWNERSHIP` | Review the OPEN drift event; the live edge differs from what LeaseGate verified. Retry still refuses while the assignment is `AMBIGUOUS`; see force revoke. |
| `REVOKE_PERMANENT_FAILURE` | Fix the provider-side cause (permissions, a pending invitation that cannot be withdrawn). |
| Discarded revoke job | Fix the transient cause (provider outage, readback that never cleared). |

**Retry revoke** (`POST /api/v1/admin/grants/{id}/retry-revoke` with `{"reason": "..."}`) clears the hold reason and
enqueues a new revoke job (op `admin_retry`). If a revoke job for the grant is already queued or running (including River's
own retry of the original job) it changes nothing and answers `outcome: already_queued`. The new job and any other revoke
job for the grant serialize on the worker's operation claim, so the provider revoke never runs twice; every attempt reads
the provider back first. A retry that hits the same cause is held again with the same reason.

## Force revoke

**Force revoke** (`POST /api/v1/admin/grants/{id}/force-revoke` with `{"reason": "..."}`) is allowed on `PROVISIONING`,
`INVITED`, `VERIFYING`, `ACTIVE`, `EXPIRED`, `REVOKING`, `VERIFY_REVOKE` and `REVOKE_OVERDUE` grants, held or not. `PLANNED`,
`PREFLIGHT` and `BLOCKED` grants have nothing written: cancel their request instead.

- `ACTIVE`/`EXPIRED` move to `REVOKING` at once as an early admin revoke (`ADMIN_REVOKED`, who, when, why).
- `INVITED`/`VERIFYING` are rolled back by the worker: our pending invitation is withdrawn and an edge is adopted for
  removal only with proof of our own write.
- `PROVISIONING` waits until the in-flight provider write lands or fails, then rolls back. It never races the write.
- The job (op `force`, carrying `force`, the operator and the reason) runs through the normal revoke path under the same
  operation claim and edge lock as every revoke job. A second force while one is queued is the same job
  (`outcome: already_queued`).

What force overrides, each recorded in the `grant.force_revoke` audit event (`overrides`):

| Override | Meaning |
| --- | --- |
| `eligibility_evidence` | Stale, unselected, `EXCLUDED` or undiscovered parent evidence (the fresh eligibility requirement). |
| `protect_tag_after_apply` | A protect tag on a parent, on an EKS access entry or a GitHub repository. The apply-time guard refused protected targets, so the tag was added after the grant was applied. |
| `edge_not_removable` | The assignment is `AMBIGUOUS` or has an OPEN drift event, and the live readback now equals the verified post-state again. |

What force never does: remove an edge without a LeaseGate ownership record (`broker_created`, created by our operation),
or one whose live readback differs from the post-state LeaseGate verified. It removes only LeaseGate's delta:

- A **shared edge** (other grants still reference it) only releases this grant's reference (`RELEASED`); the edge stays.
- An **IaC-owned EKS access entry** loses only our access policy association; the entry is never deleted.
- An IAM group membership or managed policy attachment under an IaC-owned group or policy is removed; the group or policy
  is not touched.

Refusals are audited (`grant.force_revoke.refused`, `code`) and leave the grant held, with no provider write:

| Code | Where | Hold | Next step |
| --- | --- | --- | --- |
| `NOT_LEASEGATE_OWNED` | API (`409 REVOKE_UNSAFE`) or worker | `AMBIGUOUS_OWNERSHIP` | The edge is pre-existing, IaC-owned or was created outside LeaseGate. Remove it through its owner if it must go. |
| `READBACK_MISMATCH` | worker | `AMBIGUOUS_OWNERSHIP` | Someone changed the edge. Review the drift event; once the change is reverted, force again. |
| `DELTA_REMOVAL_UNSUPPORTED` | worker | `REVOKE_GUARD_DENIED` | The provider cannot remove only our part (an AWS broker policy carrying the protect tag or `EXCLUDED` would be deleted with the edge). Detach it manually under change control. |
| `SCOPE_UNVERIFIED` | worker | `REVOKE_GUARD_DENIED` | The edge's canonical parents are unknown or differ. Rediscover and check the resources. |
| `OWNERSHIP_UNPROVEN` | worker | `REVOKE_GUARD_DENIED` | A provider ownership check failed at readback (GitHub temp team not ours or IdP synced, org or cluster no longer approved). |

The API answers `202` once the job is queued; the worker's result (REVOKED, RELEASED, or the refusal) appears on the grant
and in its audit trail within seconds. The grant detail page refreshes while the grant is moving.

## End all for an identity

**Admin > Identities > End all** first shows a preview (`GET /api/v1/admin/identities/{id}/end-all`): the identity's
active, in-flight and revoking grants (it is the beneficiary), its pending requests (requester or beneficiary) and its live
LeaseGate sessions. Confirming with a reason (`POST` on the same path) in one transaction:

1. Marks the identity `disabled` (`disabled_at`, `disabled_by`, `disabled_reason`).
2. Revokes all its LeaseGate sessions. A session still in a browser is rejected on its next request; login is denied.
3. Cancels its `PENDING_APPROVAL` requests.
4. Cancels its `PLANNED`, `PREFLIGHT` and `BLOCKED` grants (and their approved requests).
5. Force revokes every other grant it holds, with the semantics above. A grant whose edge is not LeaseGate's is refused,
   audited and counted in `grants_refused`.

It records one `identity.end_all` event with the counts, plus one event per item (`session.revoked`,
`request.cancelled`, `grant.cancel`, `grant.force_revoke.requested` or `grant.force_revoke.refused`). A disabled identity
cannot create requests or approve (portal or Slack/Jira), cannot be a beneficiary, is never notified, and a grant approved
for it before it was disabled is blocked at preflight. End all on your own identity is refused. Repeating it on a disabled
identity sweeps again and keeps the original disable record.

**Re-enable** (`POST /api/v1/admin/identities/{id}/enable`) restores login. What end all ended stays ended: request access
again.

## Residual access (read this before declaring an incident closed)

LeaseGate removes provider edges. It does not end sessions a provider already issued:

- **EKS**: a bearer token issued before the access entry or association was removed can stay valid for about 15 minutes.
- **AWS STS**: role sessions already issued live until they expire, up to the role's `MaxSessionDuration` (at most 12
  hours). The grant's residual exposure on the grant page states the bound. Use the provider's own session revocation
  (for IAM roles, "Revoke active sessions") if they must end sooner.
- **SSM and other provider sessions** (SSM Session Manager, console sessions, cloned repositories, personal tokens) are not
  terminated by LeaseGate.

## Verify

The grant reaches `REVOKED` or `RELEASED` with `revoke_verified_at` set, or shows the refusal's hold reason; its audit
chain verifies. Covered by `tests/integration/river/force_test.go`, `TestEKSForceRevokeRemovesOnlyOurAssociation`,
`TestAWSProtectedBrokerPolicyNeverRemoved` (`internal/jobs`), `internal/api/recovery_integration_test.go` and
`tests/integration/lifecycle/recovery_test.go`.
