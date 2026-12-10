//go:build integration

// Package notifyit proves the email sink end to end through the outbox
// against a digest-pinned local Mailpit SMTP capture (never a real relay).
package notifyit

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/notify"
	"github.com/arush-sal/leasegate/internal/notify/email"
)

const mailpitImage = "axllent/mailpit:v1.34.1@sha256:1c0beb8db617aa61841cfcbb166529a6c246f606059038e3b0bf08d609fbfb3d"

// mailpit starts a throwaway Mailpit on random 127.0.0.1 ports and returns
// the SMTP address and API base URL; the container is removed on cleanup.
func mailpit(t *testing.T) (smtpAddr, api string) {
	t.Helper()
	name := fmt.Sprintf("leasegate-mailpit-%d-%d", os.Getpid(), rand.IntN(1<<30))                                                                            //nolint:gosec // G404: container name only
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::1025", "-p", "127.0.0.1::8025", mailpitImage).CombinedOutput() //nolint:gosec // G204: docker CLI, generated name, pinned image
	if err != nil {
		t.Fatalf("docker run mailpit: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec // G204: generated container name
	port := func(p string) string {
		out, err := exec.Command("docker", "port", name, p+"/tcp").Output() //nolint:gosec // G204: generated container name
		if err != nil {
			t.Fatalf("docker port: %v", err)
		}
		return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	}
	smtpAddr, api = port("1025"), "http://"+port("8025")
	jobstest.Eventually(t, 30*time.Second, "mailpit ready", func() bool {
		r, err := http.Get(api + "/api/v1/messages") //nolint:gosec,noctx // G107: loopback test URL
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		c, err := net.Dial("tcp", smtpAddr)
		if err == nil {
			_ = c.Close()
		}
		return r.StatusCode == http.StatusOK && err == nil
	})
	return smtpAddr, api
}

func getJSON(t *testing.T, url string, v any) {
	t.Helper()
	r, err := http.Get(url) //nolint:gosec,noctx // G107: loopback test URL
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if err := json.UnmarshalRead(r.Body, v); err != nil {
		t.Fatal(err)
	}
}

type mailList struct {
	Total    int `json:"total"`
	Messages []struct {
		ID        string `json:"ID"`
		MessageID string `json:"MessageID"`
		Subject   string `json:"Subject"`
		To        []struct {
			Address string `json:"Address"`
		} `json:"To"`
	} `json:"messages"`
}

// TestEmailMailpit (CORE-004): an outbox notification reaches SMTP once per
// recipient with the portal link and no secret, and a redispatch does not resend.
func TestEmailMailpit(t *testing.T) {
	ctx := context.Background()
	smtpAddr, api := mailpit(t)
	e := jobstest.New(t, "")
	var req uuid.UUID
	if err := e.Pool.QueryRow(ctx, `INSERT INTO requests (requester_id, beneficiary_id, source_channel, provider, edge_key, entitlement,
		scope_hash, duration_seconds, reason, status, status_reason, required_approvers) VALUES ($1, $1, 'web', 'mock', 'mock/x/edge/1', '{}', 'h', 3600,
		'debug', 'REJECTED', 'change freeze', '{}') RETURNING id`, e.User).Scan(&req); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Emit(ctx, e.Q, audit.Message{Topic: audit.TopicRequestDecided, Key: req.String(),
		Payload: map[string]any{"request_id": req, "decision": "REJECT", "status": "REJECTED", "reason": "change freeze"}}); err != nil {
		t.Fatal(err)
	}
	sink := &email.Sink{Addr: smtpAddr, From: "LeaseGate <leasegate@example.com>"}
	d := &jobs.Dispatcher{Store: e.Store, Sinks: []notify.Sink{sink}, PublicURL: "https://leasegate.example.com"}
	if n, err := d.DispatchOnce(ctx); err != nil || n != 1 {
		t.Fatalf("dispatch = %d, %v", n, err)
	}
	if n, err := d.DispatchOnce(ctx); err != nil || n != 0 {
		t.Fatalf("redispatch = %d, %v", n, err)
	}
	var list mailList
	getJSON(t, api+"/api/v1/messages", &list)
	if list.Total != 1 || len(list.Messages) != 1 {
		t.Fatalf("mailpit messages = %+v", list)
	}
	m := list.Messages[0]
	delivery := e.Str(`SELECT id::text FROM notification_deliveries WHERE channel = 'email' AND state = 'DELIVERED'`)
	if m.Subject != "LeaseGate: access request rejected" || len(m.To) != 1 || m.To[0].Address != "alice@example.com" ||
		m.MessageID != delivery+"@leasegate" {
		t.Fatalf("message %+v (delivery %s)", m, delivery)
	}
	var full struct {
		Text string `json:"Text"`
	}
	getJSON(t, api+"/api/v1/message/"+m.ID, &full)
	if !strings.Contains(full.Text, "https://leasegate.example.com/requests/"+req.String()) || !strings.Contains(full.Text, "Reason: change freeze") {
		t.Fatalf("body = %q", full.Text)
	}
	for _, bad := range []string{"token", "secret", "password"} {
		if strings.Contains(strings.ToLower(full.Text), bad) {
			t.Fatalf("body mentions %q: %q", bad, full.Text)
		}
	}
}
