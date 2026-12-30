//go:build integration

package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// rc.6 admin recovery through the API (no worker here: the force job is
// queued, its worker result is covered by tests/integration/river).

func (e *env) revokeJobs(op string) int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant' AND args->>'op' = $1`, op)
}

func (e *env) str(sql string, args ...any) string {
	e.t.Helper()
	var s string
	if err := e.pool.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return s
}

func (e *env) liveSession(id uuid.UUID, revoked bool) {
	e.t.Helper()
	e.exec(`INSERT INTO sessions (token_hash, csrf_hash, identity_id, idle_expires_at, absolute_expires_at, revoked_at)
		VALUES (sha256(gen_random_uuid()::text::bytea), sha256(gen_random_uuid()::text::bytea), $1, now() + interval '1 hour',
		now() + interval '2 hours', CASE WHEN $2 THEN now() END)`, id, revoked)
}

func TestForceRevokeAPI(t *testing.T) {
	e := newEnv(t)
	admin := e.ids["admin"].IdentityID
	_, grantID := e.approvedGrant(edgeSafe)
	path := "/api/v1/admin/grants/" + grantID + "/force-revoke"
	if r := e.as("requester").post(path, `{"reason":"x"}`); r.Code != http.StatusForbidden {
		t.Fatalf("non-admin force = %d %s", r.Code, r.Body)
	}
	if r := e.as("admin").post(path, `{"reason":" "}`); r.Code != http.StatusBadRequest {
		t.Fatalf("blank reason = %d %s", r.Code, r.Body)
	}
	if r := e.as("admin").post(path, `{"reason":"incident"}`); r.Code != http.StatusConflict || r.errCode(t) != "CONCURRENT_STATE_CHANGED" {
		t.Fatalf("force PLANNED = %d %s", r.Code, r.Body)
	}
	if n := e.revokeJobs("force"); n != 0 {
		t.Fatal("refused force queued a job")
	}

	e.activate(grantID, edgeSafe)
	key := uuid.NewString()
	r := e.as("admin").postKey(path, `{"reason":"incident INC-1"}`, key)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "REVOKING" || r.json(t)["outcome"] != "queued" {
		t.Fatalf("force ACTIVE = %d %s", r.Code, r.Body)
	}
	if again := e.as("admin").postKey(path, `{"reason":"incident INC-1"}`, key); string(again.Body) != string(r.Body) {
		t.Fatalf("replay %s != %s", again.Body, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND state = 'REVOKING' AND reason_code = 'ADMIN_REVOKED'
		AND early_revoked_by = $2 AND early_revoke_reason = 'incident INC-1'`, grantID, admin); n != 1 {
		t.Fatal("force on ACTIVE did not record the early admin revoke")
	}
	if n := e.count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant' AND args->>'op' = 'force' AND args->>'grant_id' = $1
		AND (args->>'force')::boolean AND args->>'operator_id' = $2::text AND args->>'reason' = 'incident INC-1'`, grantID, admin); n != 1 {
		t.Fatal("force job missing or without operator and reason")
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE action = 'config.grant_force_revoke' AND allow`); n != 1 {
		t.Fatal("force decision missing")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.force_revoke.requested'
		AND actor_id = $2 AND reason = 'incident INC-1' AND payload->>'prior_state' = 'ACTIVE' AND decision_id IS NOT NULL`, grantID, admin); n != 1 {
		t.Fatal("force audit missing operator, reason or prior state")
	}
	// A second force while the job is queued is the same job.
	if r := e.as("admin").post(path, `{"reason":"again"}`); r.Code != http.StatusAccepted || r.json(t)["outcome"] != "already_queued" {
		t.Fatalf("second force = %d %s", r.Code, r.Body)
	}
	if n := e.revokeJobs("force"); n != 1 {
		t.Fatalf("%d force jobs, want 1", n)
	}

	// An edge LeaseGate never owned (recorded OBSERVED, no reference) is refused, audited, untouched.
	_, g2 := e.approvedGrant(edgeSafe2)
	e.exec(`UPDATE grants SET state = 'REVOKE_OVERDUE', reason_code = 'AMBIGUOUS_OWNERSHIP', version = version + 1 WHERE id = $1`, g2)
	e.exec(`INSERT INTO provider_assignments (provider, edge_key, broker_created, state) VALUES ('mock', $1, false, 'OBSERVED')`, edgeSafe2)
	if r := e.as("admin").post("/api/v1/admin/grants/"+g2+"/force-revoke", `{"reason":"x"}`); r.Code != http.StatusConflict || r.errCode(t) != "REVOKE_UNSAFE" {
		t.Fatalf("force observed edge = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant' AND args->>'grant_id' = $1`, g2); n != 0 {
		t.Fatal("refused force queued a job")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.force_revoke.refused'
		AND payload->>'code' = 'NOT_LEASEGATE_OWNED'`, g2); n != 1 {
		t.Fatal("refusal not audited")
	}
}

func TestRetryRevokeAPI(t *testing.T) {
	e := newEnv(t)
	_, grantID := e.approvedGrant(edgeSafe)
	e.activate(grantID, edgeSafe)
	path := "/api/v1/admin/grants/" + grantID + "/retry-revoke"
	if r := e.as("admin").post(path, `{"reason":"x"}`); r.Code != http.StatusConflict {
		t.Fatalf("retry ACTIVE = %d %s", r.Code, r.Body)
	}
	e.exec(`UPDATE grants SET state = 'REVOKING', reason_code = 'EVIDENCE_STALE', version = version + 1 WHERE id = $1`, grantID)
	if g := e.as("admin").get("/api/v1/grants/" + grantID); g.json(t)["revoke_held"] != true {
		t.Fatalf("held grant view %s", g.Body)
	}
	r := e.as("admin").post(path, `{"reason":"evidence refreshed"}`)
	if r.Code != http.StatusAccepted || r.json(t)["outcome"] != "queued" || r.json(t)["status"] != "REVOKING" {
		t.Fatalf("retry held = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND reason_code IS NULL`, grantID); n != 1 {
		t.Fatal("hold reason not cleared")
	}
	if n := e.revokeJobs("admin_retry"); n != 1 {
		t.Fatal("retry job missing")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.retry_revoke'
		AND payload->>'prior_reason' = 'EVIDENCE_STALE' AND reason = 'evidence refreshed' AND decision_id IS NOT NULL`, grantID); n != 1 {
		t.Fatal("retry audit missing")
	}
	// The queued revoke makes a second retry a no-op.
	if r := e.as("admin").post(path, `{"reason":"again"}`); r.Code != http.StatusAccepted || r.json(t)["outcome"] != "already_queued" {
		t.Fatalf("second retry = %d %s", r.Code, r.Body)
	}
	if n := e.revokeJobs("admin_retry"); n != 1 {
		t.Fatalf("%d retry jobs, want 1", n)
	}

	// River gave up on the revoke job (discarded) with no hold reason: held, retried with a new job.
	_, g2 := e.approvedGrant(edgeSafe2)
	e.exec(`UPDATE grants SET state = 'REVOKE_OVERDUE', version = version + 1 WHERE id = $1`, g2)
	e.exec(`INSERT INTO river_job (kind, args, state, max_attempts, finalized_at, queue, priority)
		VALUES ('revoke_grant', jsonb_build_object('grant_id', $1::text, 'op', 'expire'), 'discarded', 1, now(), 'default', 1)`, g2)
	if r := e.as("admin").post("/api/v1/admin/grants/"+g2+"/retry-revoke", `{"reason":"provider back"}`); r.Code != http.StatusAccepted || r.json(t)["outcome"] != "queued" {
		t.Fatalf("retry discarded = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM river_job WHERE kind = 'revoke_grant' AND args->>'grant_id' = $1 AND state = 'available'`, g2); n != 1 {
		t.Fatal("discarded revoke not re-queued")
	}
}

func TestEndAllAPI(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	admin, target := e.ids["admin"].IdentityID, e.ids["requester"].IdentityID
	_, active := e.approvedGrant(edgeSafe)
	e.activate(active, edgeSafe)
	_, planned := e.approvedGrant(edgeSafe2)
	e.liveSession(target, false)
	e.liveSession(target, false)
	e.liveSession(target, true)
	var waiting string
	if err := e.pool.QueryRow(ctx, `INSERT INTO requests (requester_id, beneficiary_id, source_channel, provider, edge_key, entitlement,
		scope_hash, duration_seconds, reason, status, required_approvers, approval_expires_at)
		VALUES ($1, $1, 'web', 'mock', $2, '{}', 'h', 3600, 'r', 'PENDING_APPROVAL', '{}', now() + interval '1 hour') RETURNING id::text`,
		target, edgeSafe).Scan(&waiting); err != nil {
		t.Fatal(err)
	}

	preview := e.as("admin").get("/api/v1/admin/identities/" + target.String() + "/end-all")
	p := preview.json(t)
	if preview.Code != http.StatusOK || p["self"] != false || p["status"] != "active" || p["active_grants"] != 1.0 || p["in_flight_grants"] != 1.0 ||
		p["revoking_grants"] != 0.0 || p["pending_requests"] != 1.0 || p["live_sessions"] != 2.0 {
		t.Fatalf("preview = %d %s", preview.Code, preview.Body)
	}
	if self := e.as("admin").get("/api/v1/admin/identities/" + admin.String() + "/end-all"); self.json(t)["self"] != true {
		t.Fatalf("self preview %s", self.Body)
	}
	path := "/api/v1/admin/identities/" + target.String() + "/end-all"
	if r := e.as("admin").post("/api/v1/admin/identities/"+admin.String()+"/end-all", `{"reason":"x"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("self end-all = %d %s", r.Code, r.Body)
	}
	if r := e.as("requester").post(path, `{"reason":"x"}`); r.Code != http.StatusForbidden {
		t.Fatalf("non-admin end-all = %d %s", r.Code, r.Body)
	}
	if r := e.as("admin").post(path, `{"reason":""}`); r.Code != http.StatusBadRequest {
		t.Fatalf("blank reason = %d %s", r.Code, r.Body)
	}
	r := e.as("admin").post(path, `{"reason":"offboarded INC-9"}`)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "disabled" || r.json(t)["outcome"] != "queued" {
		t.Fatalf("end-all = %d %s", r.Code, r.Body)
	}
	c, _ := r.json(t)["counts"].(map[string]any)
	if c["sessions_revoked"] != 2.0 || c["requests_cancelled"] != 1.0 || c["grants_cancelled"] != 1.0 || c["grants_force_revoked"] != 1.0 || c["grants_refused"] != 0.0 {
		t.Fatalf("counts %v", c)
	}
	if n := e.count(`SELECT count(*) FROM identities WHERE id = $1 AND status = 'disabled' AND disabled_by = $2
		AND disabled_reason = 'offboarded INC-9' AND disabled_at IS NOT NULL`, target, admin); n != 1 {
		t.Fatal("identity not disabled with its record")
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE identity_id = $1 AND revoked_at IS NULL`, target); n != 0 {
		t.Fatalf("%d sessions still live", n)
	}
	if s := e.str(`SELECT status FROM requests WHERE id = $1`, waiting); s != "CANCELLED" {
		t.Fatalf("pending request %s", s)
	}
	if s := e.str(`SELECT state FROM grants WHERE id = $1`, planned); s != "CANCELLED" {
		t.Fatalf("planned grant %s", s)
	}
	if s := e.str(`SELECT r.status FROM requests r JOIN grants g ON g.request_id = r.id WHERE g.id = $1`, planned); s != "CANCELLED" {
		t.Fatalf("planned grant's request %s", s)
	}
	if s := e.str(`SELECT state FROM grants WHERE id = $1`, active); s != "REVOKING" {
		t.Fatalf("active grant %s", s)
	}
	if n := e.count(`SELECT count(*) FROM river_job WHERE args->>'grant_id' = $1 AND args->>'op' = 'force'`, active); n != 1 {
		t.Fatal("active grant not force revoked")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'identity' AND entity_id = $1 AND action = 'identity.end_all'
		AND actor_id = $2 AND reason = 'offboarded INC-9' AND (payload->'counts'->>'sessions_revoked')::int = 2 AND decision_id IS NOT NULL`, target, admin); n != 1 {
		t.Fatal("parent end-all audit missing")
	}
	for action, n := range map[string]int{"session.revoked": 2, "request.cancelled": 2, "grant.cancel": 1, "grant.force_revoke.requested": 1} {
		if got := e.count(`SELECT count(*) FROM audit_events WHERE action = $1 AND correlation_id <> '' AND actor_id = $2`, action, admin); got != n {
			t.Errorf("%d %s per-item audits, want %d", got, action, n)
		}
	}
	// A disabled beneficiary cannot be given new access.
	if r := e.as("admin").post("/api/v1/requests", requestBody(edgeSafe, `"beneficiary_id":"`+target.String()+`"`)); r.Code != http.StatusBadRequest {
		t.Fatalf("request for a disabled beneficiary = %d %s", r.Code, r.Body)
	}
	// Idempotent: a repeat sweeps again and keeps the original disable record.
	again := e.as("admin").post(path, `{"reason":"second pass"}`)
	if again.Code != http.StatusAccepted || again.json(t)["outcome"] != "unchanged" {
		t.Fatalf("repeat end-all = %d %s", again.Code, again.Body)
	}
	if n := e.count(`SELECT count(*) FROM identities WHERE id = $1 AND disabled_reason = 'offboarded INC-9'`, target); n != 1 {
		t.Fatal("repeat overwrote the disable record")
	}
	if ids := e.as("admin").get("/api/v1/admin/identities?email=requester@"); ids.Code != http.StatusOK ||
		ids.json(t)["items"].([]any)[0].(map[string]any)["disabled_reason"] != "offboarded INC-9" {
		t.Fatalf("identities %s", ids.Body)
	}

	// Re-enable, audited; again is a no-op.
	en := e.as("admin").post("/api/v1/admin/identities/"+target.String()+"/enable", `{"reason":"rehired"}`)
	if en.Code != http.StatusAccepted || en.json(t)["status"] != "active" {
		t.Fatalf("enable = %d %s", en.Code, en.Body)
	}
	if n := e.count(`SELECT count(*) FROM identities WHERE id = $1 AND status = 'active' AND disabled_at IS NULL AND disabled_reason IS NULL`, target); n != 1 {
		t.Fatal("identity not re-enabled")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'identity.enabled' AND reason = 'rehired'`, target); n != 1 {
		t.Fatal("enable not audited")
	}
	if en := e.as("admin").post("/api/v1/admin/identities/"+target.String()+"/enable", `{"reason":"again"}`); en.json(t)["outcome"] != "unchanged" {
		t.Fatalf("repeat enable %s", en.Body)
	}
}
