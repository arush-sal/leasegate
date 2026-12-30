-- name: ApproverRecipients :many
-- Approvers for a request: identities whose latest-known session holds the
-- approver role and a required group, a required "user:<sub>" or a required
-- "user:<email>" (the identity's verified login email, lowercased).
-- ponytail: group membership as of recent sessions (30 days); a directory lookup replaces this if approvers rarely log in.
SELECT DISTINCT i.id FROM sessions s JOIN identities i ON i.id = s.identity_id
WHERE i.status = 'active' AND s.revoked_at IS NULL AND s.absolute_expires_at > now() - interval '30 days'
  AND 'approver' = ANY(s.roles)
  AND (s.groups && @approvers::text[] OR ('user:' || i.subject) = ANY(@approvers::text[])
       OR ('user:' || lower(i.email)) = ANY(@approvers::text[]));

-- name: AdminRecipients :many
-- Admins (emergency.created): latest-known admin sessions within 30 days.
SELECT DISTINCT i.id FROM sessions s JOIN identities i ON i.id = s.identity_id
WHERE i.status = 'active' AND s.revoked_at IS NULL AND s.absolute_expires_at > now() - interval '30 days'
  AND 'admin' = ANY(s.roles);

-- name: NotificationRequest :one
-- The request an outbox key (request or grant id) is about.
SELECT r.* FROM requests r LEFT JOIN grants g ON g.request_id = r.id
WHERE r.id = @entity_id OR g.id = @entity_id
LIMIT 1;

-- name: EnsureDelivery :exec
-- One row per (outbox, channel, recipient); portal rows are delivered on insert.
INSERT INTO notification_deliveries (outbox_id, channel, recipient_id, template, attempts, state, delivered_at, evidence)
VALUES (@outbox_id, @channel, @recipient_id, @template,
  CASE WHEN @channel = 'portal' THEN 1 ELSE 0 END,
  CASE WHEN @channel = 'portal' THEN 'DELIVERED' ELSE 'PENDING' END,
  CASE WHEN @channel = 'portal' THEN now() END, @evidence)
ON CONFLICT (outbox_id, channel, recipient_id) DO NOTHING;

-- name: PendingDeliveries :many
-- Undelivered sink rows of an outbox message with the recipient's addresses.
SELECT d.id, d.channel, d.recipient_id, i.email::text AS email,
  coalesce((SELECT m.provider_principal_id FROM identity_mappings m
    WHERE m.identity_id = i.id AND m.provider = 'slack' AND m.status = 'active' LIMIT 1), '')::text AS slack_user_id
FROM notification_deliveries d JOIN identities i ON i.id = d.recipient_id
WHERE d.outbox_id = @outbox_id AND d.state = 'PENDING'
ORDER BY d.id;

-- name: MarkDelivery :exec
-- Record one send attempt; DELIVERED when ok.
UPDATE notification_deliveries SET attempts = attempts + 1,
  state = CASE WHEN @ok::boolean THEN 'DELIVERED' ELSE state END,
  delivered_at = CASE WHEN @ok::boolean THEN now() ELSE delivered_at END,
  evidence = evidence || @evidence::jsonb
WHERE id = @id AND state = 'PENDING';

-- name: FailPendingDeliveries :exec
-- The outbox message gave up: its undelivered rows are FAILED.
UPDATE notification_deliveries SET state = 'FAILED' WHERE outbox_id = @outbox_id AND state = 'PENDING';

-- name: ListNotifications :many
-- GET /notifications: the caller's portal deliveries, newest first.
SELECT d.id, o.topic, o.payload, d.state, d.created_at FROM notification_deliveries d JOIN outbox o ON o.id = d.outbox_id
WHERE d.recipient_id = @recipient_id AND d.channel = 'portal'
  AND (sqlc.narg(before)::uuid IS NULL OR d.id < sqlc.narg(before)::uuid)
ORDER BY d.id DESC LIMIT @lim;
