---
title: "Emergency revocation"
weight: 6
---

## When to use

LeaseGate is unavailable and an operator must revoke a specific broker-created edge before service is restored.

## Preconditions

Have incident authorization, provider-native operator credentials and read-only access to the last trustworthy database.
Stop concurrent worker writes where possible. Establish the exact account/installation, principal, resource and edge.
Never touch `broker_created=false` access. Shared edges require review of all active references before removal.

## Steps

1. In an authenticated SQL console, bind `grant_id` using the console's parameter mechanism. The `:grant_id` placeholder
   below is SQL-client notation, not a LeaseGate command. This query is read-only; columns come from
   `migrations/00004_grants.sql` and `migrations/00009_operation_outcome.sql`:

   ```sql
   BEGIN READ ONLY;
   SELECT o.id AS operation_id, o.grant_id, o.kind, o.state AS operation_state,
          o.outcome, o.edge_key, o.provider_request_id, o.expected_pre_hash,
          o.expected_post, a.id AS assignment_id, a.provider,
          a.broker_created, a.removable, a.state AS assignment_state,
          a.created_by_operation_id, a.provider_ids, a.original_snapshot,
          a.post_state, r.grant_id AS referencing_grant_id, r.state AS reference_state
   FROM provider_operations o
   LEFT JOIN provider_assignments a
     ON a.id = o.assignment_id OR a.created_by_operation_id = o.id
   LEFT JOIN grant_assignment_refs r ON r.assignment_id = a.id
   WHERE o.grant_id = :'grant_id'::uuid
   ORDER BY o.created_at, r.created_at;
   COMMIT;
   ```

2. Compare operation outcomes, assignment ownership, provider IDs and ALL active references with live provider readback.
   A `SENT` marker, policy tag or matching name alone is insufficient evidence. If IDs differ or ownership is ambiguous,
   stop and escalate. Do not adopt an external edge just to remove it.
3. Apply only the exact native edge deletion approved in the incident. Examples below map to
   `internal/providers/awsiam/provider.go` (DetachUserPolicy) and GitHub collaborator deletion in
   `internal/providers/github/provider.go`. They are illustrative CLI translations, not verified sandbox commands;
   uppercase operands are evidence-derived placeholders, not environment variables or defaults:

   ```text
   aws iam detach-user-policy --user-name EXACT_USER --policy-arn EXACT_POLICY_ARN
   gh api --method DELETE /repos/EXACT_OWNER/EXACT_REPO/collaborators/EXACT_LOGIN
   ```

   Confirm the current AWS account or GitHub installation before execution. These remove an attachment/direct
   collaborator edge, not an IAM policy, user, repository or organization membership. Do not use these examples for a
   team membership, invitation, role trust policy or EKS association. Review those provider-specific operations separately.
4. Read back the exact edge until absence is established. Provider sessions/credentials already issued may persist;
   revoke those only through a separately authorized provider response. Record the native request ID and time.
5. After service returns, keep worker mutations contained and run:

   ```sh
   leasegate reconcile --read-only
   ```

   Review resulting drift and grant holds through the supported admin workflow; preserve the audit history and incident
   reference. This scan does not mark grants revoked or enqueue cleanup. Re-enable the worker only after review.

## Verify

Live readback proves the exact owned edge is absent, unrelated/preexisting access is unchanged, and every shared grant
impact is documented. Inspect `provider_operations`, `provider_assignments` and `grant_assignment_refs` again after
normal worker processing resumes.

## Evidence to keep

Authorization, exact edge and provider IDs, restricted SQL export, before/after native reads, request IDs, timestamps,
operator identity and subsequent drift review. Exclude credentials and tokens.

## What NOT to do

Do not run arbitrary destructive scripts, delete whole policies or identities, remove `broker_created=false` access,
ignore active shared references, or manually rewrite audit/ownership rows to claim success.
