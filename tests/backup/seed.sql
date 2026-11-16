-- make test-backup: grants in every interesting state on top of tests/fixtures/dev/seed.sql, so the restore
-- is checked against live, expired-unrevoked, overdue and finished grants, owned assignments and pending outbox.
WITH i AS (SELECT id FROM identities ORDER BY email LIMIT 1),
r AS (
  INSERT INTO requests (requester_id, beneficiary_id, source_channel, provider, edge_key, entitlement, scope_hash, duration_seconds, status)
  SELECT i.id, i.id, 'web', 'mock', 'bk:' || s, '{}', 'h', 3600, 'APPROVED' FROM i, unnest(ARRAY['ACTIVE', 'EXPIRED', 'REVOKE_OVERDUE', 'REVOKED']) s
  RETURNING id, edge_key)
INSERT INTO grants (request_id, state, provider, edge_key, entitlement, approved_duration_seconds, approved_diff_hash, activated_at, expires_at, revoke_verified_at, overdue_at)
SELECT r.id, substr(r.edge_key, 4), 'mock', r.edge_key, '{}', 3600, 'd',
       now() - CASE WHEN r.edge_key = 'bk:ACTIVE' THEN interval '10 minutes' ELSE interval '3 hours' END,
       now() - CASE WHEN r.edge_key = 'bk:ACTIVE' THEN interval '10 minutes' ELSE interval '3 hours' END + interval '1 hour',
       CASE WHEN r.edge_key = 'bk:REVOKED' THEN now() END,
       CASE WHEN r.edge_key = 'bk:REVOKE_OVERDUE' THEN now() - interval '1 hour' END
FROM r;
WITH a AS (INSERT INTO provider_assignments (provider, edge_key, broker_created, state) VALUES ('mock', 'bk:ACTIVE', true, 'PRESENT_VERIFIED') RETURNING id)
INSERT INTO grant_assignment_refs (grant_id, assignment_id) SELECT g.id, a.id FROM grants g, a WHERE g.edge_key = 'bk:ACTIVE';
INSERT INTO outbox (topic, key, payload) VALUES ('backup.test', 'k1', '{"n": 1}');
