// Package email is the SMTP notification sink (CORE-004, net/smtp). A
// message carries the event, status, a short reason and the portal link:
// never a token, credential or approve-by-link URL. Message-ID is the
// delivery id so a resend after a crash dedupes in mail clients.
package email

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"text/template"
	"time"

	"github.com/arush-sal/leasegate/internal/notify"
)

// Sink sends one email per notification. Password is worker-only config.
type Sink struct {
	Addr, From         string // host:port; RFC 5322 From
	Username, Password string // optional SMTP AUTH PLAIN (requires TLS except to localhost)
	StartTLS           bool
	Timeout            time.Duration // per delivery; default 30s
	Now                func() time.Time
}

// Channel implements notify.Sink.
func (*Sink) Channel() string { return "email" }

var subjects = map[string]string{
	"request.created":           "access request awaiting approval",
	"request.approval_reminder": "reminder: access request awaiting approval",
	"request.timed_out":         "access request timed out",
	"emergency.created":         "emergency access requested",
	"revoke.overdue":            "access revocation overdue",
	"grant.at_risk":             "access grant needs attention",
}

func subject(n notify.Notification) string {
	if s, ok := subjects[n.Topic]; ok {
		return s
	}
	switch n.Topic {
	case "request.decided":
		return "access request " + strings.ToLower(n.Status)
	case "grant.state_changed":
		return "access grant " + strings.ToLower(n.Status)
	}
	return "notification"
}

var body = template.Must(template.New("email").Parse(`LeaseGate: {{.Subject}}

Status: {{.Status}}
{{if .Reason}}Reason: {{.Reason}}
{{end}}
Open it in LeaseGate (sign-in required): {{.Link}}

You receive this because you are involved in this access request.
LeaseGate never sends credentials or one-click approvals by email.
`))

// oneLine drops CR/LF so no value can start a new header or body line.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(s)), " ")
}

// Message renders n as an RFC 5322 text/plain message.
func (s *Sink) Message(n notify.Notification, at time.Time) ([]byte, error) {
	from, err := mail.ParseAddress(s.From)
	if err != nil {
		return nil, fmt.Errorf("email: from: %w", err)
	}
	to, err := mail.ParseAddress(n.Recipient.Email)
	if err != nil {
		return nil, fmt.Errorf("email: recipient: %w", err)
	}
	sub := subject(n)
	var b bytes.Buffer
	for _, h := range [][2]string{
		{"From", from.String()}, {"To", to.String()}, {"Subject", "LeaseGate: " + oneLine(sub)},
		{"Date", at.UTC().Format(time.RFC1123Z)}, {"Message-ID", "<" + n.DeliveryID.String() + "@leasegate>"},
		{"MIME-Version", "1.0"}, {"Content-Type", "text/plain; charset=utf-8"}, {"Content-Transfer-Encoding", "8bit"},
	} {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	b.WriteString("\r\n")
	var text bytes.Buffer
	if err := body.Execute(&text, map[string]string{"Subject": sub, "Status": oneLine(n.Status), "Reason": oneLine(n.Reason),
		"Link": oneLine(n.Link)}); err != nil {
		return nil, err
	}
	b.WriteString(strings.ReplaceAll(text.String(), "\n", "\r\n"))
	return b.Bytes(), nil
}

// Deliver implements notify.Sink. A recipient without an address is skipped.
func (s *Sink) Deliver(ctx context.Context, n notify.Notification) error {
	if n.Recipient.Email == "" {
		return nil
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	msg, err := s.Message(n, now())
	if err != nil {
		return err
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("email: dial: %w", err)
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	host, _, _ := net.SplitHostPort(s.Addr)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("email: %w", err)
	}
	defer c.Close()                      //nolint:errcheck // Quit below reports the meaningful error
	from, _ := mail.ParseAddress(s.From) // validated by Message
	to, _ := mail.ParseAddress(n.Recipient.Email)
	err = s.send(c, host, from.Address, to.Address, msg)
	return errors.Join(err, c.Quit())
}

func (s *Sink) send(c *smtp.Client, host, from, to string, msg []byte) error {
	if s.StartTLS {
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("email: starttls: %w", err)
		}
	}
	if s.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.Username, s.Password, host)); err != nil {
			return errors.New("email: smtp authentication failed") // never echo credentials
		}
	}
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("email: mail from: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("email: rcpt: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("email: data: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("email: write: %w", err)
	}
	return w.Close()
}
