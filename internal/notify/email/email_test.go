package email_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/notify"
	"github.com/arush-sal/leasegate/internal/notify/email"
)

func note() notify.Notification {
	id := uuid.MustParse("0195d1a0-0000-7000-8000-0000000000aa")
	req := uuid.MustParse("0195d1a0-0000-7000-8000-0000000000bb")
	return notify.Notification{DeliveryID: id, Topic: "request.decided", Status: "REJECTED", Reason: "not during the freeze\r\nBcc: x@evil",
		Recipient: notify.Recipient{Email: "alice@example.com"}, RequestID: &req, Link: "https://lg.example.com/requests/" + req.String()}
}

// CORE-004: an email carries status, reason and the portal link only;
// Message-ID is the delivery id (dedupe); headers cannot be injected.
func TestMessage(t *testing.T) {
	s := &email.Sink{From: "LeaseGate <lg@example.com>"}
	msg, err := s.Message(note(), time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	head, body, ok := strings.Cut(string(msg), "\r\n\r\n")
	if !ok {
		t.Fatalf("no header/body split: %q", msg)
	}
	for _, want := range []string{"From: \"LeaseGate\" <lg@example.com>", "To: <alice@example.com>", "Subject: LeaseGate: access request rejected",
		"Message-ID: <0195d1a0-0000-7000-8000-0000000000aa@leasegate>", "Content-Type: text/plain; charset=utf-8"} {
		if !strings.Contains(head, want) {
			t.Errorf("header lacks %q:\n%s", want, head)
		}
	}
	if strings.Contains(head, "Bcc") || strings.Count(head, "\r\n") != 7 {
		t.Errorf("header injected:\n%s", head)
	}
	for _, want := range []string{"Status: REJECTED", "Reason: not during the freeze Bcc: x@evil", "https://lg.example.com/requests/0195d1a0-0000-7000-8000-0000000000bb"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	for _, bad := range []string{"token", "password", "approve?"} {
		if strings.Contains(strings.ToLower(body), bad) {
			t.Errorf("body mentions %q", bad)
		}
	}
}

func TestNoAddressIsSkipped(t *testing.T) {
	n := note()
	n.Recipient.Email = ""
	s := &email.Sink{Addr: "127.0.0.1:1", From: "lg@example.com"} // would fail to dial
	if err := s.Deliver(context.Background(), n); err != nil {
		t.Fatalf("recipient without an address: %v", err)
	}
	if s.Channel() != "email" {
		t.Fatal(s.Channel())
	}
}
