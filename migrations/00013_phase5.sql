-- +goose Up
-- Phase 5 (FLOW-002/003/004, CORE-003/004). Approval deadline and reminder
-- bookkeeping, extension and emergency template references on requests;
-- Slack/Jira identity mappings (identity_mappings providers 'slack' and
-- 'jira', bound only by a portal link code or an admin review); channel
-- audit origins; Jira status deliveries; one-time Slack link codes (only the
-- SHA-256 is stored) and webhook replay dedupe digests.
ALTER TABLE requests
  ADD COLUMN approval_expires_at timestamptz,
  ADD COLUMN reminded_at         timestamptz,
  ADD COLUMN extends_grant_id    uuid REFERENCES grants (id),
  ADD COLUMN template_id         text CHECK (template_id IS NULL OR btrim(template_id) <> '');
CREATE INDEX requests_pending_deadline ON requests (approval_expires_at) WHERE status = 'PENDING_APPROVAL';

ALTER TABLE identity_mappings DROP CONSTRAINT identity_mappings_provider_check,
  ADD CONSTRAINT identity_mappings_provider_check CHECK (provider IN ('aws', 'eks', 'github', 'mock', 'slack', 'jira'));
ALTER TABLE audit_events DROP CONSTRAINT audit_events_origin_check,
  ADD CONSTRAINT audit_events_origin_check CHECK (origin IN ('web', 'api', 'worker', 'reconciler', 'detector', 'slack', 'jira'));
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_channel_check,
  ADD CONSTRAINT notification_deliveries_channel_check CHECK (channel IN ('portal', 'email', 'slack', 'jira'));

CREATE TABLE channel_link_codes (
  code_hash   text PRIMARY KEY CHECK (btrim(code_hash) <> ''),
  channel     text NOT NULL CHECK (channel IN ('slack')),
  identity_id uuid NOT NULL REFERENCES identities (id),
  expires_at  timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > created_at)
);
CREATE INDEX channel_link_codes_expires ON channel_link_codes (expires_at);

CREATE TABLE channel_replays (
  channel text NOT NULL CHECK (channel IN ('slack', 'jira')),
  digest  text NOT NULL CHECK (btrim(digest) <> ''),
  seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (channel, digest)
);
CREATE INDEX channel_replays_seen ON channel_replays (seen_at);

-- +goose Down
DROP TABLE channel_replays;
DROP TABLE channel_link_codes;
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_channel_check,
  ADD CONSTRAINT notification_deliveries_channel_check CHECK (channel IN ('portal', 'email', 'slack'));
ALTER TABLE audit_events DROP CONSTRAINT audit_events_origin_check,
  ADD CONSTRAINT audit_events_origin_check CHECK (origin IN ('web', 'api', 'worker', 'reconciler', 'detector'));
ALTER TABLE identity_mappings DROP CONSTRAINT identity_mappings_provider_check,
  ADD CONSTRAINT identity_mappings_provider_check CHECK (provider IN ('aws', 'eks', 'github', 'mock'));
DROP INDEX requests_pending_deadline;
ALTER TABLE requests
  DROP COLUMN template_id,
  DROP COLUMN extends_grant_id,
  DROP COLUMN reminded_at,
  DROP COLUMN approval_expires_at;
