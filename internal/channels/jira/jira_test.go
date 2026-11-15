package jira

import (
	"context"
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"github.com/arush-sal/leasegate/internal/notify"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type memory map[string]bool

func (m memory) Claim(_ context.Context, c, d string) (bool, error) {
	k := c + d
	if m[k] {
		return false, nil
	}
	m[k] = true
	return true, nil
}
func TestVerify(t *testing.T) {
	v := Verifier{Secret: "test", Replays: memory{}}
	run := func(body, sig, id string) error {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("X-Hub-Signature", sig)
		r.Header.Set("X-Atlassian-Webhook-Identifier", id)
		_, err := v.Verify(httptest.NewRecorder(), r)
		return err
	}
	body := `{"webhookEvent":"jira:issue_created"}`
	sig := "sha256=" + channelhttp.MAC("test", body)
	if run(body, sig, "one") != nil {
		t.Fatal("valid rejected")
	}
	if run(body, sig, "one") == nil {
		t.Fatal("replay accepted")
	}
	if run(body, sig, "other-unsigned-id") == nil {
		t.Fatal("replay with rotated unsigned identifier accepted")
	}
	if run(body, "bad", "two") == nil {
		t.Fatal("bad signature accepted")
	}
	if run(body, sig, "") == nil {
		t.Fatal("missing id accepted")
	}
	if run(strings.Repeat("x", 65537), sig, "three") == nil {
		t.Fatal("oversize accepted")
	}
}
func TestSink(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		u, p, ok := r.BasicAuth()
		if !ok || u != "api-user" || p != "test-token" || r.URL.EscapedPath() != "/rest/api/3/issue/LG-1/comment" {
			t.Error("incorrect call")
		}
		w.WriteHeader(201)
	}))
	defer srv.Close()
	s := NewSink(srv.URL, "api-user", "test-token", true)
	n := notify.Notification{SourceChannel: "slack", ExternalRef: "LG-1"}
	if err := s.Deliver(context.Background(), n); err != nil || calls != 0 {
		t.Fatal("did not skip")
	}
	n.SourceChannel = "jira"
	if err := s.Deliver(context.Background(), n); err != nil || calls != 1 {
		t.Fatalf("delivery %v calls %d", err, calls)
	}
}
