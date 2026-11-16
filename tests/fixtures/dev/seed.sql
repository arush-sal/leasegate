-- LeaseGate dev seed (make dev). DEV ONLY: fake mock-provider data, no real accounts.
-- Idempotent: re-running refreshes observed_at (evidence goes stale after 24h, so `make dev` re-seeds on every start).
-- Ownership model (ADR-0012): protected by admin discovery tag or admin selection only, tag wins, anything else UNKNOWN.
--   mock:resource/dev-readers    untagged + MANAGEABLE + fresh => CONFIRMED_NON_TF (grantable)
--   mock:resource/alice-dev      untagged + MANAGEABLE + fresh => CONFIRMED_NON_TF (grantable)
--   mock:resource/bob-dev        untagged + MANAGEABLE + fresh => CONFIRMED_NON_TF (grantable)
--   mock:resource/prod-admins    tagged  (+ MANAGEABLE, tag wins) => PROTECTED_TF (blocked)
--   mock:resource/unreviewed     discovered, never selected        => UNKNOWN (blocked)
-- Each requester (alice, bob) has a mock principal mock:resource/<user>-dev with three edges, listed for the UI by
-- GET /api/v1/mock/requestables (the principal is named after the email local part):
--   mock:edge/<user>-dev:dev-readers   parents all CONFIRMED_NON_TF => grantable (eligible)
--   mock:edge/<user>-dev:prod-admins   one protected parent         => PROTECTED_TF (worst parent wins)
--   mock:edge/<user>-dev:unreviewed    one never-selected parent    => UNKNOWN (blocked)
-- Emergency grants (admin alice for bob) use the same eligible edges via POST /api/v1/admin/emergency-grants.
BEGIN;

-- Non-loginable identity that owns the seed's admin selections (FK target).
INSERT INTO identities (issuer, subject, connector_id, email, status)
VALUES ('leasegate-dev-seed', 'seed-admin', 'seed', 'seed-admin@example.com', 'disabled')
ON CONFLICT (issuer, subject) DO NOTHING;

INSERT INTO approved_provider_scopes (provider, scope_key, external_id, status, approved_by, approved_at, protect_tag_key, protect_tag_value)
SELECT 'mock', 'dev-account', 'dev-account', 'approved', i.id, now(), 'leasegate-protect', 'true'
FROM identities i WHERE i.issuer = 'leasegate-dev-seed' AND i.subject = 'seed-admin'
ON CONFLICT (provider, scope_key) DO UPDATE SET status = 'approved', protect_tag_key = 'leasegate-protect',
  protect_tag_value = 'true', updated_at = now();

INSERT INTO resources (provider, key, kind, parent_keys, metadata)
VALUES ('mock', 'mock:resource/dev-readers', 'resource', '{}', '{"tags":{}}'),
       ('mock', 'mock:resource/alice-dev', 'resource', '{}', '{"tags":{}}'),
       ('mock', 'mock:resource/bob-dev', 'resource', '{}', '{"tags":{}}'),
       ('mock', 'mock:resource/prod-admins', 'resource', '{}', '{"tags":{"leasegate-protect":"true"}}'),
       ('mock', 'mock:resource/unreviewed', 'resource', '{}', '{"tags":{}}')
ON CONFLICT (key) DO UPDATE SET lifecycle = 'active', metadata = EXCLUDED.metadata, last_seen_at = now();

INSERT INTO resources (provider, key, kind, parent_keys, metadata)
SELECT 'mock', 'mock:edge/' || u || '-dev:' || t, 'edge', ARRAY['mock:resource/' || u || '-dev', 'mock:resource/' || t], '{}'::jsonb
FROM unnest(ARRAY['alice', 'bob']) AS u, unnest(ARRAY['dev-readers', 'prod-admins', 'unreviewed']) AS t
ON CONFLICT (key) DO UPDATE SET lifecycle = 'active', parent_keys = EXCLUDED.parent_keys, last_seen_at = now();

-- Fresh tag observations (discovery side). Only the tagged resource has tag_protected.
INSERT INTO protected_resources (resource_id, key, source, tag_protected, tag_evidence, observed_at, evidence_digest)
SELECT r.id, r.key, CASE WHEN r.key = 'mock:resource/prod-admins' THEN 'DISCOVERY_TAG' ELSE 'ADMIN_SELECTION' END,
       r.key = 'mock:resource/prod-admins', r.metadata, now(), 'sha256:dev-seed-' || r.key
FROM resources r WHERE r.kind = 'resource' AND r.key LIKE 'mock:resource/%'
ON CONFLICT (key) DO UPDATE SET observed_at = now(), tag_protected = EXCLUDED.tag_protected,
  tag_evidence = EXCLUDED.tag_evidence, evidence_digest = EXCLUDED.evidence_digest, updated_at = now();

-- Admin selection. Everything but "unreviewed" is MANAGEABLE; prod-admins stays protected because the tag wins.
UPDATE protected_resources p SET admin_selection = 'MANAGEABLE', selected_by = i.id, selection_reason = 'dev seed',
  selected_at = now(), updated_at = now()
FROM identities i
WHERE i.issuer = 'leasegate-dev-seed' AND i.subject = 'seed-admin'
  AND p.key IN ('mock:resource/dev-readers', 'mock:resource/alice-dev', 'mock:resource/bob-dev', 'mock:resource/prod-admins');

COMMIT;
