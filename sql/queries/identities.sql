-- name: UpsertIdentity :one
INSERT INTO identities (issuer, subject, upstream_subject, connector_id, email, verified_domain)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (issuer, subject) DO UPDATE SET
  email = EXCLUDED.email,
  email_history = CASE WHEN identities.email = EXCLUDED.email THEN identities.email_history
                       ELSE identities.email_history || to_jsonb(identities.email) END,
  upstream_subject = EXCLUDED.upstream_subject,
  connector_id = EXCLUDED.connector_id,
  verified_domain = EXCLUDED.verified_domain,
  updated_at = now()
RETURNING *;

-- name: GetIdentity :one
SELECT * FROM identities WHERE id = $1;

-- name: IdentityEmailsByIDs :many
SELECT id, email FROM identities WHERE id = ANY($1::uuid[]);
