-- name: InsertPolicyDecision :exec
INSERT INTO policy_decisions (id, entrypoint, action, actor_id, input_evidence, input_digest, bundle_sha256, code,
  allow, reasons, eval_error, guard_result, guard_error)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13);
