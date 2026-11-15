-- name: LastAuditEvent :one
SELECT seq, hash FROM audit_events WHERE entity_type = $1 AND entity_id = $2 ORDER BY seq DESC LIMIT 1;

-- name: InsertAuditEvent :one
INSERT INTO audit_events (entity_type, entity_id, seq, actor_id, actor_kind, origin, action, reason, before_digest,
  after_digest, payload, decision_id, correlation_id, prev_hash, hash, occurred_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
RETURNING id;

-- name: ListAuditEvents :many
SELECT * FROM audit_events WHERE entity_type = $1 AND entity_id = $2 ORDER BY seq;
