-- name: ClaimChannelReplay :execrows
INSERT INTO channel_replays (channel, digest) VALUES ($1,$2) ON CONFLICT DO NOTHING;

-- name: ChannelIdentity :one
SELECT i.* FROM identities i JOIN identity_mappings m ON m.identity_id=i.id
WHERE m.provider=$1 AND m.provider_principal_id=$2 AND m.status='active'
AND m.proof_at IS NOT NULL AND m.verification_method IN ('portal_link_code','admin_review') AND i.status='active';

-- name: CreateChannelLinkCode :exec
INSERT INTO channel_link_codes (code_hash,channel,identity_id,expires_at) VALUES ($1,'slack',$2,$3);

-- name: ConsumeChannelLinkCode :one
DELETE FROM channel_link_codes WHERE code_hash=$1 AND channel='slack' AND expires_at > $2 RETURNING identity_id;

-- name: ChannelLinkIdentityForUpdate :one
SELECT * FROM identities WHERE id=$1 FOR UPDATE;
