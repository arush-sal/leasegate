package channels

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fakeIDs struct{ err error }

func (i fakeIDs) Resolve(_ context.Context, _ Channel, id string) (session.Principal, error) {
	return session.Principal{Subject: id}, i.err
}

type fakeCore struct {
	submit, decide, status int
	in                     Intake
	body                   RequestInput
	d                      Decision
	err                    error
}

func (c *fakeCore) Submit(_ context.Context, _ session.Principal, in Intake, b RequestInput) (Result, error) {
	c.submit++
	c.in = in
	c.body = b
	return Result{Status: "PENDING_APPROVAL"}, c.err
}
func (c *fakeCore) Decide(_ context.Context, _ session.Principal, in Intake, _ uuid.UUID, d Decision) (Result, error) {
	c.decide++
	c.in = in
	c.d = d
	return Result{Status: "APPROVED"}, c.err
}
func (c *fakeCore) Status(context.Context, session.Principal, uuid.UUID) (RequestStatus, error) {
	c.status++
	return RequestStatus{Version: 3, Status: "PENDING_APPROVAL"}, c.err
}

type replayMap map[string]bool

func (m replayMap) Claim(_ context.Context, c, d string) (bool, error) {
	k := c + d
	if m[k] {
		return false, nil
	}
	m[k] = true
	return true, nil
}
func testHandler(c *fakeCore, ids Identities) http.Handler {
	cfg := config.Config{}
	cfg.Slack.Enabled = true
	cfg.Slack.SigningSecret = "test"
	cfg.Jira.Enabled = true
	cfg.Jira.WebhookSecret = "jira-test"
	cfg.Jira.CatalogField = "catalog"
	cfg.Jira.DurationField = "duration"
	cfg.Jira.ReasonField = "reason"
	return NewHandler(HandlerDeps{Config: cfg, Core: c, Identities: ids, Replays: replayMap{}})
}
func signedSlack(h http.Handler, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ts := fmt.Sprint(time.Now().Unix())
	r.Header.Set("X-Slack-Request-Timestamp", ts)
	r.Header.Set("X-Slack-Signature", "v0="+channelhttp.MAC("test", "v0:"+ts+":"+body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestSlackCommands(t *testing.T) {
	c := &fakeCore{}
	h := testHandler(c, fakeIDs{})
	body := url.Values{"team_id": {"T1"}, "user_id": {"U1"}, "trigger_id": {"event-1"}, "text": {"request developers 2h investigating incident"}}.Encode()
	w := signedSlack(h, "/api/v1/integrations/slack/commands", body)
	if w.Code != 200 || c.submit != 1 || c.in.IdempotencyKey != "slack:event-1" || c.body.Reason != "investigating incident" || c.body.DurationSeconds == nil || *c.body.DurationSeconds != 7200 {
		t.Fatalf("response=%d %s core=%+v", w.Code, w.Body, c)
	}
	if w := signedSlack(h, "/api/v1/integrations/slack/commands", body); w.Code != 401 {
		t.Fatal("replay accepted")
	}
	c = &fakeCore{}
	w = signedSlack(testHandler(c, fakeIDs{ErrUnlinked}), "/api/v1/integrations/slack/commands", body)
	if c.submit != 0 || !strings.Contains(w.Body.String(), "link your account in the portal") {
		t.Fatalf("unlinked=%s", w.Body)
	}
	c = &fakeCore{err: errors.New("test-secret-private")}
	w = signedSlack(testHandler(c, fakeIDs{}), "/api/v1/integrations/slack/commands", body)
	if strings.Contains(w.Body.String(), "test-secret-private") {
		t.Fatal("leaked internal error")
	}
	c.err = &Error{Code: domain.ErrCodePolicyDenied, Message: "denied by policy"}
	w = signedSlack(testHandler(c, fakeIDs{}), "/api/v1/integrations/slack/commands", body)
	if !strings.Contains(w.Body.String(), "denied by policy") {
		t.Fatal("safe error missing")
	}
}
func TestSlackInteractions(t *testing.T) {
	c := &fakeCore{}
	h := testHandler(c, fakeIDs{})
	id := uuid.NewString()
	payload := `{"type":"block_actions","team":{"id":"T1"},"user":{"id":"U2"},"actions":[{"action_id":"approve","value":"` + id + `"}],"trigger_id":"act-1"}`
	w := signedSlack(h, "/api/v1/integrations/slack/interactions", url.Values{"payload": {payload}}.Encode())
	if w.Code != 200 || c.decide != 1 || !c.d.Approve || c.d.Version != 3 {
		t.Fatalf("response=%s core=%+v", w.Body, c)
	}
	payload = `{"type":"view_submission","team":{"id":"T1"},"user":{"id":"U2"},"view":{"id":"V1","callback_id":"leasegate_reject","private_metadata":"` + id + `:3","state":{"values":{"reason":{"reason":{"value":""}}}}}}`
	w = signedSlack(h, "/api/v1/integrations/slack/interactions", url.Values{"payload": {payload}}.Encode())
	if c.decide != 1 || !strings.Contains(w.Body.String(), "errors") {
		t.Fatalf("empty rejection=%s", w.Body)
	}
	payload = strings.Replace(payload, `"value":""`, `"value":"not needed"`, 1)
	w = signedSlack(h, "/api/v1/integrations/slack/interactions", url.Values{"payload": {payload}}.Encode())
	if c.decide != 2 || c.d.Approve || c.d.Reason != "not needed" {
		t.Fatalf("reject=%s %+v", w.Body, c)
	}
}
func TestJiraNeverApproves(t *testing.T) {
	for _, event := range []string{"jira:issue_created", "jira:issue_updated", "approve"} {
		c := &fakeCore{}
		h := testHandler(c, fakeIDs{})
		b, _ := json.Marshal(map[string]any{"webhookEvent": event, "user": map[string]string{"accountId": "account"}, "issue": map[string]any{"key": "LG-1", "fields": map[string]any{"reporter": map[string]string{"accountId": "account"}, "catalog": "developers", "duration": 7200, "reason": "incident"}}})
		r := httptest.NewRequest("POST", "/api/v1/integrations/jira/webhook", strings.NewReader(string(b)))
		r.Header.Set("X-Hub-Signature", "sha256="+channelhttp.MAC("jira-test", string(b)))
		r.Header.Set("X-Atlassian-Webhook-Identifier", "event-1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || c.decide != 0 {
			t.Fatalf("%s: %d decisions=%d", event, w.Code, c.decide)
		}
		if event == "jira:issue_created" && (c.submit != 1 || c.in.Channel != Jira || c.in.ExternalEventID != "LG-1" || c.in.IdempotencyKey != "jira:event-1") {
			t.Fatalf("core=%+v", c)
		}
		if event != "jira:issue_created" && c.submit != 0 {
			t.Fatal("unexpected intake")
		}
	}
}

// Reporter is editable in Jira; only the signed initiating user is the actor.
func TestJiraActorIsInitiatingUser(t *testing.T) {
	post := func(fields map[string]any, user any) (*fakeCore, int) {
		c := &fakeCore{}
		h := testHandler(c, fakeIDs{})
		body := map[string]any{"webhookEvent": "jira:issue_created", "issue": map[string]any{"key": "LG-2", "fields": fields}}
		if user != nil {
			body["user"] = user
		}
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/api/v1/integrations/jira/webhook", strings.NewReader(string(b)))
		r.Header.Set("X-Hub-Signature", "sha256="+channelhttp.MAC("jira-test", string(b)))
		r.Header.Set("X-Atlassian-Webhook-Identifier", "event-2")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return c, w.Code
	}
	base := func(reporter string) map[string]any {
		return map[string]any{"reporter": map[string]string{"accountId": reporter}, "catalog": "developers", "reason": "incident"}
	}
	if c, code := post(base("victim"), map[string]string{"accountId": "attacker"}); code != 403 || c.submit != 0 {
		t.Fatalf("reporter != initiating user: code=%d submit=%d", code, c.submit)
	}
	if c, code := post(base("victim"), nil); code == 200 || c.submit != 0 {
		t.Fatalf("missing initiating user: code=%d submit=%d", code, c.submit)
	}
	if c, code := post(base("me"), map[string]string{"accountId": "me"}); code != 200 || c.submit != 1 {
		t.Fatalf("self intake: code=%d submit=%d", code, c.submit)
	}
}

func TestSlackRejectOpensModal(t *testing.T) {
	c := &fakeCore{}
	cfg := config.Config{}
	cfg.Slack.Enabled = true
	cfg.Slack.SigningSecret = "test"
	called := false
	h := NewHandler(HandlerDeps{Config: cfg, Core: c, Identities: fakeIDs{}, Replays: replayMap{}, OpenModal: func(_ context.Context, trigger string, view map[string]any) error {
		called = true
		if trigger != "trigger" || view["callback_id"] != "leasegate_reject" || !strings.HasSuffix(view["private_metadata"].(string), ":3") {
			t.Errorf("invalid modal: %v", view)
		}
		return nil
	}})
	payload := `{"type":"block_actions","team":{"id":"T1"},"user":{"id":"U2"},"trigger_id":"trigger","actions":[{"action_id":"reject","value":"` + uuid.NewString() + `"}]}`
	w := signedSlack(h, "/api/v1/integrations/slack/interactions", url.Values{"payload": {payload}}.Encode())
	if w.Code != 200 || !called || c.decide != 0 {
		t.Fatalf("modal=%v decide=%d body=%s", called, c.decide, w.Body)
	}
}

func TestIntegrationRoutesFailClosed(t *testing.T) {
	h := NewHandler(HandlerDeps{})
	for _, path := range []string{"/api/v1/integrations/slack/commands", "/api/v1/integrations/slack/interactions", "/api/v1/integrations/jira/webhook"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader("bad")))
		if w.Code != 401 || !strings.Contains(w.Body.String(), `"code":"NOT_AUTHORIZED"`) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestSlackExplicitVersionAndRequiredReason(t *testing.T) {
	c := &fakeCore{}
	h := testHandler(c, fakeIDs{})
	id := uuid.NewString()
	payload := `{"type":"block_actions","team":{"id":"T1"},"user":{"id":"U2"},"trigger_id":"act-version","actions":[{"action_id":"approve","value":"` + id + `:7"}]}`
	w := signedSlack(h, "/api/v1/integrations/slack/interactions", url.Values{"payload": {payload}}.Encode())
	if w.Code != 200 || c.status != 0 || c.d.Version != 7 {
		t.Fatalf("version not preserved: %+v %s", c, w.Body)
	}
	for _, text := range []string{"request catalog", "request catalog 2h"} {
		body := url.Values{"team_id": {"T1"}, "user_id": {"U1"}, "trigger_id": {uuid.NewString()}, "text": {text}}.Encode()
		_ = signedSlack(h, "/api/v1/integrations/slack/commands", body)
	}
	if c.submit != 0 {
		t.Fatal("missing reason reached Core")
	}
}
