//go:build integration

package jobs_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/notify"
)

// fakeSink records deliveries; failNext fails that many calls first.
type fakeSink struct {
	ch       string
	mu       sync.Mutex
	got      []notify.Notification
	failNext int
}

func (f *fakeSink) Channel() string { return f.ch }

func (f *fakeSink) Deliver(_ context.Context, n notify.Notification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext > 0 {
		f.failNext--
		return errors.New("sink down")
	}
	f.got = append(f.got, n)
	return nil
}

func session(e *jobstest.Env, id uuid.UUID, roles, groups []string) {
	e.T.Helper()
	if _, err := e.Pool.Exec(context.Background(), `INSERT INTO sessions (token_hash, csrf_hash, identity_id, roles, groups, groups_verified_at,
		idle_expires_at, absolute_expires_at) VALUES (sha256(gen_random_uuid()::text::bytea), sha256(gen_random_uuid()::text::bytea), $1, $2, $3,
		now(), now() + interval '1 hour', now() + interval '1 hour')`, id, roles, groups); err != nil {
		e.T.Fatal(err)
	}
}

// CORE-004: the dispatcher fans each outbox row out per recipient and sink,
// sends outside the transaction, retries only undelivered rows with the same
// delivery id, and marks the row DELIVERED once every delivery is done.
// request.created goes to the approvers in its required groups.
func TestDispatcherFanOut(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	var approver, outsider uuid.UUID
	for name, id := range map[string]*uuid.UUID{"approver": &approver, "outsider": &outsider} {
		if err := e.Pool.QueryRow(ctx, `INSERT INTO identities (issuer, subject, connector_id, email) VALUES ('https://dex.test', $1, 'google', $1||'@example.com') RETURNING id`, name).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	session(e, approver, []string{"approver"}, []string{"group:a"})
	session(e, outsider, []string{"approver"}, []string{"group:b"})
	now := time.Now()
	req := pending(e, now, now.Add(time.Hour))
	if _, err := audit.Emit(ctx, e.Q, audit.Message{Topic: "request.created", Key: req.String(),
		Payload: map[string]any{"request_id": req, "status": "PENDING_APPROVAL", "reason": strings.Repeat("r", 600)}}); err != nil {
		t.Fatal(err)
	}
	email := &fakeSink{ch: "email", failNext: 1}
	jira := &fakeSink{ch: "jira"}
	d := &jobs.Dispatcher{Store: e.Store, Sinks: []notify.Sink{email, jira}, PublicURL: "https://lg.example.com/",
		Backoff: func(int) time.Duration { return 0 }}
	if _, err := d.DispatchOnce(ctx); err == nil {
		t.Fatal("sink failure not reported")
	}
	if s := e.Str(`SELECT state FROM outbox`); s != "PENDING" {
		t.Fatalf("outbox %s after a sink failure", s)
	}
	if n, err := d.DispatchOnce(ctx); err != nil || n != 1 {
		t.Fatalf("retry = %d, %v", n, err)
	}
	if s := e.Str(`SELECT state FROM outbox`); s != "DELIVERED" {
		t.Fatalf("outbox %s", s)
	}
	// Requester (alice) and the in-group approver; never the outsider.
	if n := e.Count(`SELECT count(*) FROM notification_deliveries WHERE state = 'DELIVERED' AND recipient_id = ANY($1)`,
		[]uuid.UUID{e.User, approver}); n != 4 {
		t.Fatalf("delivered rows = %d, want portal+email for 2 recipients", n)
	}
	if n := e.Count(`SELECT count(*) FROM notification_deliveries WHERE recipient_id = $1`, outsider); n != 0 {
		t.Fatal("approver outside the required group notified")
	}
	if len(email.got) != 2 {
		t.Fatalf("email deliveries = %d", len(email.got))
	}
	ids := map[uuid.UUID]bool{}
	for _, n := range email.got {
		ids[n.DeliveryID] = true
		if n.Link != "https://lg.example.com/requests/"+req.String() || n.Topic != "request.created" || n.Status != "PENDING_APPROVAL" ||
			n.Recipient.Email == "" || len(n.Reason) > 300 || n.RequestID == nil || *n.RequestID != req {
			t.Fatalf("notification %+v", n)
		}
	}
	if len(ids) != 2 {
		t.Fatal("delivery ids not unique per recipient")
	}
	if len(jira.got) != 0 {
		t.Fatal("jira sink called for a web request")
	}
}

// The Jira sink is only for requests taken in through Jira, once per message.
func TestDispatcherJiraOnlyForJiraRequests(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	now := time.Now()
	req := pending(e, now, now.Add(time.Hour))
	if _, err := e.Pool.Exec(ctx, `UPDATE requests SET source_channel = 'jira', external_event_id = 'OPS-7' WHERE id = $1`, req); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Emit(ctx, e.Q, audit.Message{Topic: audit.TopicRequestTimedOut, Key: req.String(),
		Payload: map[string]any{"request_id": req, "status": "TIMED_OUT"}}); err != nil {
		t.Fatal(err)
	}
	jira := &fakeSink{ch: "jira"}
	if n, err := (&jobs.Dispatcher{Store: e.Store, Sinks: []notify.Sink{jira}}).DispatchOnce(ctx); err != nil || n != 1 {
		t.Fatalf("dispatch = %d, %v", n, err)
	}
	if len(jira.got) != 1 || jira.got[0].SourceChannel != "jira" || jira.got[0].ExternalRef != "OPS-7" || jira.got[0].Status != "TIMED_OUT" {
		t.Fatalf("jira = %+v", jira.got)
	}
}

// A "user:<email>" approver (matched on the verified login email) is notified like a group member.
func TestApproverRecipientsByEmail(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	var lead, other uuid.UUID
	for id, email := range map[*uuid.UUID]string{&lead: "Lead@Example.com", &other: "other@example.com"} {
		if err := e.Pool.QueryRow(ctx, `INSERT INTO identities (issuer, subject, connector_id, email) VALUES ('https://dex.test', $1, 'google', $1) RETURNING id`, email).Scan(id); err != nil {
			t.Fatal(err)
		}
		session(e, *id, []string{"approver"}, []string{})
	}
	got, err := e.Q.ApproverRecipients(ctx, []string{"user:lead@example.com"})
	if err != nil || len(got) != 1 || got[0] != lead {
		t.Fatalf("recipients = %v, %v; want only the named approver", got, err)
	}
}

// rc.6 end-all: a disabled identity is never a recipient, on any channel
// (portal included), whether as requester, beneficiary or approver.
func TestDispatcherSkipsDisabledIdentities(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	var approver uuid.UUID
	if err := e.Pool.QueryRow(ctx, `INSERT INTO identities (issuer, subject, connector_id, email, status) VALUES ('https://dex.test', 'appr', 'google', 'appr@example.com', 'disabled') RETURNING id`).Scan(&approver); err != nil {
		t.Fatal(err)
	}
	session(e, approver, []string{"approver"}, []string{"group:a"})
	now := time.Now()
	req := pending(e, now, now.Add(time.Hour))
	if _, err := e.Pool.Exec(ctx, `UPDATE identities SET status = 'disabled' WHERE id = $1`, e.User); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Emit(ctx, e.Q, audit.Message{Topic: "request.created", Key: req.String(),
		Payload: map[string]any{"request_id": req, "status": "PENDING_APPROVAL"}}); err != nil {
		t.Fatal(err)
	}
	email := &fakeSink{ch: "email"}
	if n, err := (&jobs.Dispatcher{Store: e.Store, Sinks: []notify.Sink{email}}).DispatchOnce(ctx); err != nil || n != 1 {
		t.Fatalf("dispatch = %d, %v", n, err)
	}
	if n := e.Count(`SELECT count(*) FROM notification_deliveries`); n != 0 || len(email.got) != 0 {
		t.Fatalf("%d deliveries, %d emails to disabled identities", n, len(email.got))
	}
	if s := e.Str(`SELECT state FROM outbox`); s != "DELIVERED" {
		t.Fatalf("outbox %s", s)
	}
}
