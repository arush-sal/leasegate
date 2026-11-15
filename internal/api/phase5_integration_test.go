//go:build integration

package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
)

// Admin protected-evidence view (admin and auditor; never requesters).
func TestProtectedResourcesView(t *testing.T) {
	e := newEnv(t)
	if r := e.as("requester").get("/api/v1/admin/protected-resources"); r.Code != http.StatusForbidden {
		t.Fatalf("requester = %d", r.Code)
	}
	r := e.as("auditor").get("/api/v1/admin/protected-resources?limit=2")
	if r.Code != http.StatusOK {
		t.Fatalf("auditor = %d %s", r.Code, r.Body)
	}
	page := r.json(t)
	if items := page["items"].([]any); len(items) != 2 || page["next_cursor"] == nil {
		t.Fatalf("page = %s", r.Body)
	}
	all := e.as("admin").get("/api/v1/admin/protected-resources").json(t)["items"].([]any)
	byKey := map[string]map[string]any{}
	for _, it := range all {
		m := it.(map[string]any)
		byKey[m["key"].(string)] = m
	}
	if len(byKey) != 5 || byKey[resStale]["stale"] != true || byKey[resSafe]["stale"] != false || byKey[resTagged]["tag_protected"] != true ||
		byKey[resSafe]["admin_selection"] != "MANAGEABLE" || byKey[resSafe]["provider"] != "mock" || byKey[resSafe]["evidence_digest"] != "sha256:seed" {
		t.Fatalf("items = %v", byKey)
	}
}

// The effective configuration view exposes timings, caps and which channels
// are on; never a secret.
func TestAdminConfigView(t *testing.T) {
	e := newEnv(t, func(d *api.Deps) {
		d.AdminConfig = api.AdminConfig{PolicyDigest: "sha256:p", ApprovalReminderSeconds: 7200, Channels: api.ChannelsState{Slack: true}}
		d.ApprovalTimeout, d.EmergencyMaxPerDay = 0, 2
	})
	if r := e.as("auditor").get("/api/v1/admin/config"); r.Code != http.StatusForbidden {
		t.Fatalf("auditor = %d", r.Code)
	}
	r := e.as("admin").get("/api/v1/admin/config")
	c := r.json(t)
	if r.Code != http.StatusOK || c["policy_digest"] != "sha256:p" || c["approval_timeout_seconds"] != float64(86400) ||
		c["approval_reminder_seconds"] != float64(7200) || c["emergency_max_seconds"] != float64(3600) || c["emergency_max_per_day"] != float64(2) ||
		c["default_request_seconds"] != float64(21600) || c["channels"].(map[string]any)["slack"] != true {
		t.Fatalf("config = %d %s", r.Code, r.Body)
	}
}

// Portal notifications: the caller's own deliveries only.
func TestNotificationsView(t *testing.T) {
	e := newEnv(t)
	reqID := e.create("requester", edgeSafe, "")["request_id"].(string)
	if _, err := (&jobs.Dispatcher{Store: &postgres.Store{Pool: e.pool}}).DispatchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	items := e.as("requester").get("/api/v1/notifications").json(t)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("requester notifications = %v", items)
	}
	n := items[0].(map[string]any)
	if n["topic"] != "request.created" || n["request_id"] != reqID || n["status"] != "PENDING_APPROVAL" || n["state"] != "DELIVERED" {
		t.Fatalf("notification = %v", n)
	}
	if items := e.as("requester2").get("/api/v1/notifications").json(t)["items"].([]any); len(items) != 0 {
		t.Fatalf("other identity sees %v", items)
	}
}

// Audit filters: actor, action and a time window.
func TestAuditFilters(t *testing.T) {
	e := newEnv(t)
	e.create("requester", edgeSafe, "")
	e.create("requester2", edgeSafe2, "")
	c := e.as("auditor")
	r := c.get("/api/v1/audit?action=request.created&actor_id=" + e.ids["requester"].IdentityID.String())
	items := r.json(t)["items"].([]any)
	if r.Code != http.StatusOK || len(items) != 1 || items[0].(map[string]any)["action"] != "request.created" {
		t.Fatalf("filtered audit = %d %s", r.Code, r.Body)
	}
	if items := c.get("/api/v1/audit?since=2999-01-01T00:00:00Z").json(t)["items"].([]any); len(items) != 0 {
		t.Fatalf("future since = %v", items)
	}
	if n := len(c.get("/api/v1/audit?until=2999-01-01T00:00:00Z&action=request.created").json(t)["items"].([]any)); n != 2 {
		t.Fatalf("until = %d", n)
	}
	for _, q := range []string{"since=yesterday", "actor_id=x", "action=" + strings.Repeat("a", 200)} {
		if r := c.get("/api/v1/audit?" + q); r.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", q, r.Code)
		}
	}
}

// FLOW-002: the requester sees the rejection reason on the request.
func TestRejectReasonVisible(t *testing.T) {
	e := newEnv(t)
	reqID := e.create("requester", edgeSafe, "")["request_id"].(string)
	if r := e.as("approver").post("/api/v1/requests/"+reqID+"/reject", `{"version":1,"reason":"change freeze until Monday"}`); r.Code != http.StatusAccepted {
		t.Fatalf("reject = %d %s", r.Code, r.Body)
	}
	v := e.as("requester").get("/api/v1/requests/" + reqID).json(t)
	if v["status"] != "REJECTED" || v["status_reason"] != "change freeze until Monday" ||
		v["approval"].(map[string]any)["rejection_reason"] != "change freeze until Monday" {
		t.Fatalf("request = %v", v)
	}
}

// SEC-001: an auditor provisions through no channel: portal writes are
// role-gated (TestRoleGates) and Core refuses Slack and Jira alike.
func TestAuditorCannotProvisionAnyChannel(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	core := api.NewCore(e.d)
	reqID := e.createIAM("requester", iamBody(acctKey+"/iam/group-member/devs/alice", "iam_group_member", "member", ""))
	for _, ch := range []channels.Channel{channels.Slack, channels.Jira} {
		in := channels.Intake{Channel: ch, ExternalEventID: "ev-" + string(ch), IdempotencyKey: string(ch) + ":k"}
		_, err := core.Submit(context.Background(), e.ids["auditor"], in, channels.RequestInput{CatalogID: "devs", Reason: "x"})
		chErr(t, err, domain.ErrCodeNotAuthorized)
		_, err = core.Decide(context.Background(), e.ids["auditor"], in, mustUUID(t, reqID), channels.Decision{Approve: true, Version: 1})
		chErr(t, err, domain.ErrCodeNotAuthorized)
	}
	// Jira never approves, even for an approver.
	_, err := core.Decide(context.Background(), e.ids["approver"], channels.Intake{Channel: channels.Jira, ExternalEventID: "j", IdempotencyKey: "jira:j"},
		mustUUID(t, reqID), channels.Decision{Approve: true, Version: 1})
	chErr(t, err, domain.ErrCodeNotAuthorized)
	if n := e.count(`SELECT count(*) FROM requests`) + e.count(`SELECT count(*) FROM grants`); n != 1 {
		t.Fatalf("rows = %d, want only the portal request", n)
	}
}

// FLOW-002: an approval past approval_expires_at is refused even before the sweep ran.
func TestApproveAfterDeadlineRefused(t *testing.T) {
	e := newEnv(t)
	reqID := e.create("requester", edgeSafe, "")["request_id"].(string)
	e.exec(`UPDATE requests SET approval_expires_at = now() - interval '1 second' WHERE id = $1`, reqID)
	if r := e.approve("approver", reqID, 1, ""); r.Code != http.StatusConflict {
		t.Fatalf("approve after deadline = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE request_id = $1`, reqID); n != 0 {
		t.Fatal("grant created past the approval deadline")
	}
}
