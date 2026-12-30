-- Worker and orchestration queries (W3). river_job is not in the sqlc schema
-- (rivermigrate owns it), so queries touching it are plain SQL in internal/jobs.

-- name: LockEdge :exec
-- Per-edge advisory lock, held only for the enclosing short transaction.
SELECT pg_advisory_xact_lock(hashtext(@edge_key::text));

-- name: SetGrantReason :one
-- Reason-only hold (no state change); versioned like a transition.
UPDATE grants SET reason_code = @reason_code, version = version + 1, updated_at = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: LatestOperation :one
SELECT * FROM provider_operations WHERE grant_id = $1 AND kind = $2 ORDER BY created_at DESC, id DESC LIMIT 1;

-- name: InsertGrantPlan :exec
INSERT INTO grant_plans (grant_id, approved_diff_hash, diff, preflight_evidence, evidence_digest, rollback)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (grant_id) DO NOTHING;

-- name: GrantAssignment :one
-- The live assignment this grant holds (or held) a reference on.
SELECT a.* FROM provider_assignments a JOIN grant_assignment_refs r ON r.assignment_id = a.id
WHERE r.grant_id = $1 AND a.state <> 'REMOVED_VERIFIED'
ORDER BY r.created_at DESC LIMIT 1;

-- name: ReleaseGrantRefs :exec
UPDATE grant_assignment_refs SET state = 'RELEASED', released_at = now()
WHERE grant_id = $1 AND assignment_id = $2 AND state = 'ACTIVE';

-- name: CountActiveRefs :one
SELECT count(*) FROM grant_assignment_refs WHERE assignment_id = $1 AND state = 'ACTIVE';

-- name: SetAssignmentState :exec
UPDATE provider_assignments SET state = @state, lock_version = lock_version + 1, updated_at = now(),
  removable = CASE WHEN @state::text = 'AMBIGUOUS' THEN false ELSE removable END
WHERE id = @id;

-- name: InsertDriftEvent :exec
INSERT INTO drift_events (provider, edge_key, assignment_id, kind, expected, observed)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: InsertInvite :exec
INSERT INTO invites (grant_id, provider_invitation_id, deadline, evidence) VALUES ($1, $2, $3, $4)
ON CONFLICT (provider_invitation_id) DO NOTHING;

-- name: AcceptInvites :exec
UPDATE invites SET state = 'ACCEPTED', accepted_at = now() WHERE grant_id = $1 AND state = 'PENDING';

-- name: ExpiredInviteGrants :many
SELECT DISTINCT g.id, g.version FROM grants g JOIN invites i ON i.grant_id = g.id
WHERE g.state = 'INVITED' AND i.state = 'PENDING' AND i.deadline < now();

-- name: GrantInvite :one
SELECT * FROM invites WHERE grant_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1;

-- name: MarkInviteWithdrawn :exec
-- The provider reported this grant's invitation withdrawn (still to be proven
-- by readback, so the state is kept): from here on no present edge on the
-- target can have come from it, and none is adopted (SEC-003).
UPDATE invites SET cancelled_at = now() WHERE grant_id = $1 AND state IN ('PENDING', 'EXPIRED') AND cancelled_at IS NULL;

-- name: CancelInvites :exec
-- Only after readback proved the provider invitation withdrawn.
UPDATE invites SET state = 'CANCELLED', cancelled_at = coalesce(cancelled_at, now()) WHERE grant_id = $1 AND state IN ('PENDING', 'EXPIRED');

-- name: ExpireInvites :exec
UPDATE invites SET state = 'EXPIRED' WHERE grant_id = $1 AND state = 'PENDING';

-- name: OverdueGrants :many
-- Pure-SQL overdue detector input (spec 6.2): watched states past expires_at + grace.
SELECT id, version FROM grants
WHERE state IN ('ACTIVE', 'EXPIRED', 'REVOKING', 'VERIFY_REVOKE')
  AND expires_at + make_interval(secs => @grace_seconds::float8) < now()
ORDER BY expires_at
FOR UPDATE SKIP LOCKED;

-- name: ExpiredActiveGrants :many
SELECT id, version FROM grants WHERE state = 'ACTIVE' AND expires_at <= now()
ORDER BY expires_at
FOR UPDATE SKIP LOCKED;

-- name: StaleOperations :many
-- In-flight provider operations nobody touched for longer than the job
-- timeout, on live grants that are not held for a human.
SELECT o.id FROM provider_operations o JOIN grants g ON g.id = o.grant_id
WHERE o.state IN ('INTENT', 'SENT') AND o.updated_at < now() - make_interval(secs => @older_seconds::float8)
  AND (o.lease_until IS NULL OR o.lease_until < now())
  AND g.state NOT IN ('BLOCKED', 'CANCELLED', 'REVOKED', 'RELEASED')
  AND coalesce(g.reason_code, '') <> ALL(@held_reasons::text[])
ORDER BY o.updated_at;

-- name: ClaimOperation :one
-- Lease the operation to one actor (CAS on the lease); zero rows: someone
-- else holds a live lease. Touching updated_at keeps it off the stale list.
UPDATE provider_operations SET lease_owner = @owner, updated_at = now(),
  lease_until = now() + make_interval(secs => @lease_seconds::float8)
WHERE id = @id AND (lease_until IS NULL OR lease_until < now())
RETURNING *;

-- name: ReleaseOperation :exec
UPDATE provider_operations SET lease_owner = NULL, lease_until = NULL WHERE id = @id AND lease_owner = @owner;

-- name: InflightApplyForEdge :one
-- Another grant's APPLY still in flight on this edge (unique by index).
SELECT g.id, g.reason_code FROM provider_operations o JOIN grants g ON g.id = o.grant_id
WHERE o.edge_key = @edge_key AND o.kind = 'APPLY' AND o.state IN ('INTENT', 'SENT') AND o.grant_id <> @grant_id;

-- name: RequestAdminAuthorized :one
-- Whether the request's recorded server decision allowed an actor holding the
-- admin role (for an emergency request: the emergency.create decision). The
-- worker guard's Admin comes only from this, never from a grant flag. No
-- recorded roles is not admin (false, never NULL).
SELECT coalesce(pd.allow AND pd.input_evidence->'actor'->'roles' @> '["admin"]'::jsonb
        AND (NOT r.emergency OR pd.action = 'emergency.create'), false)::boolean AS admin
FROM requests r JOIN policy_decisions pd ON pd.id = r.decision_id
WHERE r.id = $1;

-- name: AtRiskGrants :many
-- Grants held before ACTIVE (a write may have landed with no expiry clock)
-- with no alert since the hold was recorded.
SELECT g.id, g.state, g.reason_code FROM grants g
WHERE g.state IN ('PROVISIONING', 'INVITED', 'VERIFYING') AND g.reason_code = ANY(@reasons::text[])
  AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.topic = @topic AND o.key = g.id::text AND o.created_at >= g.updated_at)
ORDER BY g.updated_at
FOR UPDATE OF g SKIP LOCKED;

-- name: ArchiveDeadLetter :exec
INSERT INTO job_dead_letters (river_job_id, kind, args, errors, finalized_at) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (river_job_id) DO NOTHING;

-- name: ApprovedScopes :many
SELECT * FROM approved_provider_scopes WHERE status = 'approved' ORDER BY provider, scope_key;

-- name: ClaimOutbox :many
-- Lease up to @max ready rows; a lease that expired is reclaimable.
UPDATE outbox SET lease_owner = @owner, lease_until = now() + make_interval(secs => @lease_seconds::float8),
  attempts = attempts + 1
WHERE id IN (
  SELECT o.id FROM outbox o
  WHERE o.state = 'PENDING' AND o.next_attempt_at <= now() AND (o.lease_until IS NULL OR o.lease_until < now())
  ORDER BY o.next_attempt_at, o.id
  LIMIT @max
  FOR UPDATE SKIP LOCKED)
RETURNING *;

-- name: MarkOutboxDelivered :execrows
UPDATE outbox SET state = 'DELIVERED', delivered_at = now(), lease_owner = NULL, lease_until = NULL, last_error = NULL
WHERE id = @id AND lease_owner = @owner AND state = 'PENDING';

-- name: FailOutbox :execrows
UPDATE outbox SET lease_owner = NULL, lease_until = NULL, last_error = @last_error, retry_class = @retry_class,
  next_attempt_at = now() + make_interval(secs => @backoff_seconds::float8),
  state = CASE WHEN @give_up::boolean THEN 'FAILED' ELSE 'PENDING' END
WHERE id = @id AND lease_owner = @owner AND state = 'PENDING';

-- name: OutboxRecipients :many
-- Portal recipients: requester and beneficiary of the grant's or request's request.
SELECT DISTINCT unnest(ARRAY[r.requester_id, r.beneficiary_id])::uuid AS recipient_id
FROM requests r LEFT JOIN grants g ON g.request_id = r.id
WHERE r.id = @entity_id OR g.id = @entity_id;

-- name: InsertDelivery :exec
INSERT INTO notification_deliveries (outbox_id, channel, recipient_id, template, attempts, state, delivered_at, evidence)
VALUES ($1, 'portal', $2, $3, 1, 'DELIVERED', now(), $4)
ON CONFLICT (outbox_id, channel, recipient_id) DO NOTHING;

-- name: RequestDecisionInput :one
-- The policy input recorded with the request's server decision: the
-- request-time requester snapshot the worker re-authorizes from (plan risk #2).
SELECT r.required_approvers, r.duration_seconds, pd.input_evidence
FROM requests r JOIN policy_decisions pd ON pd.id = r.decision_id
WHERE r.id = $1;

-- name: ScopeDiscovery :one
SELECT * FROM scope_discovery WHERE scope_id = $1;

-- name: SaveScopeDiscovery :exec
INSERT INTO scope_discovery (scope_id, cursor, pass_protect_tag_key, pass_protect_tag_value, last_pass_started_at,
  last_pass_completed_at, last_error, last_error_at)
VALUES (@scope_id, @cursor, @pass_protect_tag_key, @pass_protect_tag_value, @last_pass_started_at,
  @last_pass_completed_at, @last_error, @last_error_at)
ON CONFLICT (scope_id) DO UPDATE SET cursor = EXCLUDED.cursor, pass_protect_tag_key = EXCLUDED.pass_protect_tag_key,
  pass_protect_tag_value = EXCLUDED.pass_protect_tag_value, last_pass_started_at = EXCLUDED.last_pass_started_at,
  last_pass_completed_at = EXCLUDED.last_pass_completed_at, last_error = EXCLUDED.last_error,
  last_error_at = EXCLUDED.last_error_at, updated_at = now();

-- name: ScopeDiscoveryStatus :many
-- Every approved scope with its discovery status (NULLs: discovery has not touched it yet).
SELECT s.provider, s.scope_key, d.last_pass_started_at, d.last_pass_completed_at, d.last_error, d.last_error_at
FROM approved_provider_scopes s LEFT JOIN scope_discovery d ON d.scope_id = s.id
WHERE s.status = 'approved' ORDER BY s.provider, s.scope_key;
