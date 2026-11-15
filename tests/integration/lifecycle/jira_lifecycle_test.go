//go:build integration

package lifecycle

import (
	"context"
	"encoding/json"
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"github.com/arush-sal/leasegate/internal/channels/jira"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func channelJiraCall(t *testing.T, e *channelLifecycle, event, reporter, webhookID string) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"webhookEvent": event, "user": map[string]string{"accountId": reporter}, "issue": map[string]any{"key": "LG-101", "fields": map[string]any{"reporter": map[string]string{"accountId": reporter, "emailAddress": "untrusted@example.com"}, "custom_catalog": "channel-access", "custom_duration": 2, "custom_reason": "lifecycle incident"}}})
	r, err := http.NewRequestWithContext(context.Background(), "POST", e.server.URL+"/api/v1/integrations/jira/webhook", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Hub-Signature", "sha256="+channelhttp.MAC(e.cfg.Jira.WebhookSecret, string(b)))
	r.Header.Set("X-Atlassian-Webhook-Identifier", webhookID)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}
func TestJiraIntakeToRevoked(t *testing.T) {
	e := newChannelLifecycle(t)
	jobstest.Start(t, e.worker)
	var comments atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "worker-user" || p != "worker-test-token" || r.URL.Path != "/rest/api/3/issue/LG-101/comment" {
			t.Error("unexpected Jira call")
		}
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		raw, _ := json.Marshal(b)
		if strings.Contains(string(raw), "worker-test-token") {
			t.Error("credential in comment")
		}
		comments.Add(1)
		w.WriteHeader(201)
	}))
	defer fake.Close()
	event := uuid.NewString()
	code, out := channelJiraCall(t, e, "jira:issue_created", "jira-alice", event)
	if code != 200 {
		t.Fatal(code, out)
	}
	rawID, ok := out["request_id"].(string)
	if !ok {
		t.Fatal("no request", out)
	}
	id := uuid.MustParse(rawID)
	if code, _ := channelJiraCall(t, e, "jira:issue_created", "jira-alice", event); code != 401 {
		t.Fatal("replay accepted")
	}
	gid := approveExisting(t, e.approver, e.server.URL, id.String())
	e.e.WaitState(gid, domain.GrantActive, 20*time.Second)
	e.e.WaitState(gid, domain.GrantRevoked, 30*time.Second)
	req, err := e.e.Q.GetRequest(context.Background(), id)
	if err != nil || req.SourceChannel != "jira" || req.BeneficiaryID != e.e.User {
		t.Fatalf("request=%+v error=%v", req, err)
	}
	e.dispatch(t, jira.NewSink(fake.URL, "worker-user", "worker-test-token", true))
	if comments.Load() < 2 {
		t.Fatalf("status comments=%d", comments.Load())
	}
	e.e.VerifyChain("request", id)
	e.e.VerifyChain("grant", gid)
}
func TestJiraNeverApproves(t *testing.T) {
	e := newChannelLifecycle(t)
	for _, event := range []string{"jira:issue_updated", "approve", "reject"} {
		code, out := channelJiraCall(t, e, event, "jira-alice", uuid.NewString())
		if code != 200 || out["status"] != "ignored" {
			t.Fatal(event, code, out)
		}
	}
	if n := e.e.Count(`SELECT count(*) FROM requests`); n != 0 {
		t.Fatalf("unsupported events created %d requests", n)
	}
	if n := e.e.Count(`SELECT count(*) FROM approvals`); n != 0 {
		t.Fatalf("Jira wrote %d approvals", n)
	}
}
