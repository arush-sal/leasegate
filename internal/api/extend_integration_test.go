//go:build integration

package api_test

import (
	"net/http"
	"testing"
)

// FLOW-003: extending an ACTIVE grant is a new request that needs approval;
// its grant shares the existing broker-owned edge.
func TestExtendGrant(t *testing.T) {
	e := newEnv(t)
	_, grantID := e.approvedGrant(edgeSafe)
	path := "/api/v1/grants/" + grantID + "/extend"
	body := `{"version":2,"duration_seconds":3600,"reason":"still debugging"}`
	if r := e.as("requester").post(path, `{"version":1,"duration_seconds":3600,"reason":"x"}`); r.Code != http.StatusConflict {
		t.Fatalf("extend non-active = %d %s", r.Code, r.Body)
	}
	e.activate(grantID, edgeSafe)
	for name, tc := range map[string]struct {
		who, body string
		code      int
	}{
		"auditor":      {"auditor", body, http.StatusForbidden},
		"outsider":     {"requester2", body, http.StatusNotFound},
		"blank reason": {"requester", `{"version":2,"duration_seconds":3600,"reason":" "}`, http.StatusBadRequest},
		"no duration":  {"requester", `{"version":2,"duration_seconds":0,"reason":"x"}`, http.StatusBadRequest},
		"stale":        {"requester", `{"version":1,"duration_seconds":3600,"reason":"x"}`, http.StatusConflict},
	} {
		if r := e.as(tc.who).post(path, tc.body); r.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", name, r.Code, r.Body, tc.code)
		}
	}
	r := e.as("requester").post(path, body)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "PENDING_APPROVAL" {
		t.Fatalf("extend = %d %s", r.Code, r.Body)
	}
	reqID := r.json(t)["request_id"].(string)
	if n := e.count(`SELECT count(*) FROM requests WHERE id = $1 AND extends_grant_id = $2 AND edge_key = $3 AND duration_seconds = 3600
		AND approval_expires_at IS NOT NULL`, reqID, grantID, edgeSafe); n != 1 {
		t.Fatal("extension request not linked to the grant")
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE action = 'extension.create' AND code = 'ALLOW'`); n != 1 {
		t.Fatalf("extension decisions = %d", n)
	}
	if g := e.as("requester").get("/api/v1/requests/" + reqID); g.json(t)["extends_grant_id"] != grantID {
		t.Fatalf("request view = %s", g.Body)
	}
	// Approval is the normal approval path and plans a second grant on the same edge.
	if a := e.approve("approver", reqID, 1, ""); a.Code != http.StatusAccepted || a.json(t)["status"] != "PLANNED" {
		t.Fatalf("approve extension = %d %s", a.Code, a.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE edge_key = $1`, edgeSafe); n != 2 {
		t.Fatalf("grants on the edge = %d", n)
	}
}
