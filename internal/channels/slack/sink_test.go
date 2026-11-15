package slack

import (
	"context"
	"encoding/json"
	"github.com/arush-sal/leasegate/internal/notify"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSink(t *testing.T) {
	calls := 0
	id := uuid.New()
	delivery := uuid.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/chat.postMessage" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("invalid API call")
		}
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Fatal(err)
		}
		if b["channel"] != "U1" || b["client_msg_id"] != delivery.String() || !strings.Contains(stringMustJSON(b), id.String()) {
			t.Errorf("body=%v", b)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	sink := NewSink(srv.URL, "test-token")
	n := notify.Notification{DeliveryID: delivery, Topic: "request.created", RequestID: &id, Link: "https://portal.test/requests/" + id.String()}
	if err := sink.Deliver(context.Background(), n); err != nil || calls != 0 {
		t.Fatalf("skip=%v %d", err, calls)
	}
	n.Recipient.SlackUserID = "T1:U1"
	if err := sink.Deliver(context.Background(), n); err != nil || calls != 1 {
		t.Fatalf("send=%v %d", err, calls)
	}
}
func stringMustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestModalOpener(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/views.open" || r.Header.Get("Authorization") != "Bearer worker-token" {
			t.Error("invalid modal call")
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["trigger_id"] != "trigger" {
			t.Error("missing trigger")
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	if err := NewModalOpener(srv.URL, "worker-token")(context.Background(), "trigger", map[string]any{"type": "modal"}); err != nil {
		t.Fatal(err)
	}
}
