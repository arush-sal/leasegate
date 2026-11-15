//go:build integration

package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/policy"
)

// racingAuthz commits a concurrent emergency for the beneficiary right after
// OPA evaluated the cap with the pre-race count.
type racingAuthz struct {
	*policy.Authorizer
	e *env
}

func (r racingAuthz) Authorize(ctx context.Context, a policy.Actor, req policy.Request) (policy.Decision, error) {
	d, err := r.Authorizer.Authorize(ctx, a, req)
	if req.Action == policy.ActionEmergencyCreate {
		r.e.exec(`INSERT INTO requests (requester_id, beneficiary_id, source_channel, provider, edge_key, entitlement, scope_hash, duration_seconds, emergency, status)
			VALUES ($1, $1, 'web', 'mock', 'race/'||gen_random_uuid(), '{}', 'h', 600, true, 'APPROVED')`, r.e.ids["admin"].IdentityID)
	}
	return d, err
}

// FLOW-004: the OPA cap is checked against the count re-read under the
// beneficiary lock, even when the Go cap is higher than the policy cap.
func TestEmergencyCapRace(t *testing.T) {
	e := newEnv(t)
	e = newEnvFrom(e, func(d *api.Deps) { d.EmergencyMaxPerDay = 10; d.Authz = racingAuthz{e.authz.(*policy.Authorizer), e} })
	if r := e.as("admin").post("/api/v1/admin/emergency-grants", requestBody(edgeSafe, `"duration_seconds":600`)); r.Code != http.StatusConflict {
		t.Fatalf("emergency with a concurrent emergency committed = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests WHERE emergency AND edge_key NOT LIKE 'race/%'`); n != 0 {
		t.Fatalf("%d emergency requests stored past a stale policy count", n)
	}
}

// FLOW-004 / T-29: emergency grants are capped at 3600 s and at
// EmergencyMaxPerDay per beneficiary per 24 h, in OPA and in Go, and every
// refusal is audited.
func TestEmergencyCaps(t *testing.T) {
	e := newEnv(t, func(d *api.Deps) { d.EmergencyMaxPerDay = 2 })
	extra := resSafe + "/edge/u3"
	e.exec(`INSERT INTO resources (provider, key, kind, parent_keys) VALUES ('mock', $1, 'edge', $2)`, extra, []string{resSafe})
	admin := e.as("admin")
	if r := admin.post("/api/v1/admin/emergency-grants", requestBody(edgeSafe, `"duration_seconds":3601`)); r.Code != http.StatusForbidden || r.errCode(t) != "POLICY_DENIED" {
		t.Fatalf("over 3600 s = %d %s", r.Code, r.Body)
	}
	for _, edge := range []string{edgeSafe, edgeSafe2} {
		if r := admin.post("/api/v1/admin/emergency-grants", requestBody(edge, `"duration_seconds":3600`)); r.Code != http.StatusAccepted {
			t.Fatalf("emergency %s = %d %s", edge, r.Code, r.Body)
		}
	}
	r := admin.post("/api/v1/admin/emergency-grants", requestBody(extra, `"duration_seconds":600`))
	if r.Code != http.StatusForbidden || r.errCode(t) != "POLICY_DENIED" {
		t.Fatalf("third emergency in 24 h = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests WHERE emergency`); n != 2 {
		t.Fatalf("%d emergency requests stored", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'emergency.create.denied' AND reason LIKE '%daily cap%'`); n != 1 {
		t.Fatalf("daily-cap denial audits = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE topic = 'emergency.created'`); n != 2 {
		t.Fatalf("emergency notifications = %d", n)
	}
	// Older than 24 h no longer counts.
	e.exec(`UPDATE requests SET created_at = now() - interval '25 hours' WHERE emergency`)
	if r := admin.post("/api/v1/admin/emergency-grants", requestBody(extra, `"duration_seconds":600`)); r.Code != http.StatusAccepted {
		t.Fatalf("emergency after 24 h = %d %s", r.Code, r.Body)
	}
}

// FLOW-004: a template_id must name an emergency catalog template whose edge
// for the beneficiary is the requested one.
func TestEmergencyTemplate(t *testing.T) {
	e := newEnv(t, func(d *api.Deps) {
		d.Catalog = append(d.Catalog, api.CatalogItem{ID: "bg-devs", Provider: "aws", Title: "Break glass", TargetKey: devs,
			Entitlement: testCatalog[0].Entitlement, Emergency: true})
	})
	e.seedAWS()
	e.exec(`INSERT INTO identity_mappings (identity_id, provider, provider_principal_id, provider_principal_name, verification_method,
		reviewer_id, proof_at, status) VALUES ($1, 'aws', 'AIDABOB', $2, 'admin_review', $1, now(), 'active')`, e.ids["admin"].IdentityID, bob)
	body := func(edge, tmpl string) string {
		kind, perm := "iam_group_member", "member"
		if edge == acctKey+"/iam/user-assume/bob/deploy" {
			kind, perm = "iam_role_assume", "assume"
		}
		return `{"provider":"aws","edge_key":"` + edge + `","entitlement":{"kind":"` + kind + `","permission":"` + perm +
			`"},"reason":"INC-9","duration_seconds":600,"template_id":"` + tmpl + `"}`
	}
	admin := e.as("admin")
	for name, b := range map[string]string{
		"unknown template":       body(acctKey+"/iam/group-member/devs/bob", "nope"),
		"non-emergency template": body(acctKey+"/iam/group-member/devs/bob", "devs"),
		"edge not the template":  body(acctKey+"/iam/user-assume/bob/deploy", "bg-devs"),
	} {
		if r := admin.post("/api/v1/admin/emergency-grants", b); r.Code != http.StatusBadRequest || r.errCode(t) != "INVALID_REQUEST" {
			t.Errorf("%s = %d %s", name, r.Code, r.Body)
		}
	}
	if n := e.count(`SELECT count(*) FROM requests`); n != 0 {
		t.Fatalf("%d requests stored", n)
	}
	r := admin.post("/api/v1/admin/emergency-grants", body(acctKey+"/iam/group-member/devs/bob", "bg-devs"))
	if r.Code != http.StatusAccepted {
		t.Fatalf("template emergency = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests WHERE emergency AND template_id = 'bg-devs'`); n != 1 {
		t.Fatal("template not recorded")
	}
}
