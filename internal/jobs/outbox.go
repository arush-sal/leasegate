package jobs

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/notify"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// errLeaseLost: another dispatcher reclaimed the row after our lease expired.
var errLeaseLost = errors.New("jobs: outbox lease lost")

// Dispatcher delivers outbox rows. Rows are claimed with FOR UPDATE SKIP
// LOCKED under a lease; the DELIVERED mark commits only while the lease is
// still ours (a crashed dispatcher's lease expires and is reclaimed).
//
// Each row fans out to one notification_deliveries row per (channel,
// recipient): portal rows are delivered on insert; Sinks (email, slack,
// jira) are called outside any transaction, each delivered row is marked,
// and a retry sends only the rows still PENDING with the same DeliveryID
// (at least once). The outbox row is DELIVERED once no sink row is pending.
type Dispatcher struct {
	Store       *postgres.Store
	Owner       string        // lease owner id; default random
	Lease       time.Duration // default 30s
	MaxAttempts int           // then FAILED; default 10
	Batch       int32         // default 50
	Backoff     func(attempt int) time.Duration
	Log         *slog.Logger
	Sinks       []notify.Sink // external channels; the portal is built in
	PublicURL   string        // portal base for notification links
}

func (d *Dispatcher) defaults() {
	if d.Owner == "" {
		d.Owner = "dispatcher-" + uuid.NewString()
	}
	if d.Lease <= 0 {
		d.Lease = 30 * time.Second
	}
	if d.MaxAttempts <= 0 {
		d.MaxAttempts = 10
	}
	if d.Batch <= 0 {
		d.Batch = 50
	}
	if d.Backoff == nil {
		d.Backoff = ExpBackoff(time.Second, 5*time.Minute)
	}
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
}

// DispatchOnce claims one batch and delivers it; returns rows delivered.
func (d *Dispatcher) DispatchOnce(ctx context.Context) (int, error) {
	d.defaults()
	rows, err := db.New(d.Store.Pool).ClaimOutbox(ctx, db.ClaimOutboxParams{Owner: &d.Owner, LeaseSeconds: d.Lease.Seconds(), Max: d.Batch})
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, row := range rows {
		err := d.deliver(ctx, row)
		switch {
		case err == nil:
			n++
		case errors.Is(err, errLeaseLost):
		default:
			errs = append(errs, d.fail(ctx, row, err))
		}
	}
	return n, errors.Join(errs...)
}

// topicRequestCreated is the API's new-request topic (approvers notified).
const topicRequestCreated = "request.created"

func (d *Dispatcher) deliver(ctx context.Context, row db.Outbox) error {
	var req *db.Request
	err := d.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		id, err := uuid.Parse(row.Key)
		if err != nil {
			return nil // not an entity: log sink only
		}
		r, err := q.NotificationRequest(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		req = &r
		recipients, err := d.recipients(ctx, q, row.Topic, r)
		if err != nil {
			return err
		}
		ev := jsonb(map[string]any{"owner": d.Owner, "attempt": row.Attempts})
		// Every grant step reaches the portal; external channels only the ones a person acts on.
		external := row.Topic != audit.TopicGrantStateChanged || slices.Contains(sinkGrantStates, payloadStr(row, "to", "state"))
		for _, rc := range recipients {
			if err := q.EnsureDelivery(ctx, db.EnsureDeliveryParams{OutboxID: row.ID, Channel: "portal", RecipientID: rc,
				Template: row.Topic, Evidence: ev}); err != nil {
				return err
			}
			for _, sk := range d.Sinks {
				if !external {
					break
				}
				// A ticket tracker updates the originating ticket once per message.
				if sk.Channel() == notifyJira && (r.SourceChannel != notifyJira || rc != r.RequesterID) {
					continue
				}
				if err := q.EnsureDelivery(ctx, db.EnsureDeliveryParams{OutboxID: row.ID, Channel: sk.Channel(), RecipientID: rc,
					Template: row.Topic, Evidence: ev}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if req != nil && len(d.Sinks) > 0 {
		if err := d.send(ctx, row, *req); err != nil {
			return err
		}
	}
	n, err := db.New(d.Store.Pool).MarkOutboxDelivered(ctx, db.MarkOutboxDeliveredParams{ID: row.ID, Owner: &d.Owner})
	if err != nil {
		return err
	}
	if n == 0 {
		return errLeaseLost
	}
	d.Log.Info("outbox delivered", "topic", row.Topic, "key", row.Key, "outbox_id", row.ID)
	return nil
}

const notifyJira = "jira"

// recipients: requester and beneficiary; the required approvers of a new or
// reminded request; admins of an emergency. A disabled identity (rc.6
// end-all) is never a recipient, on any channel.
func (d *Dispatcher) recipients(ctx context.Context, q *db.Queries, topic string, r db.Request) ([]uuid.UUID, error) {
	out := []uuid.UUID{r.RequesterID, r.BeneficiaryID}
	var more []uuid.UUID
	var err error
	switch topic {
	case topicRequestCreated, audit.TopicApprovalReminder:
		more, err = q.ApproverRecipients(ctx, r.RequiredApprovers)
	case audit.TopicEmergencyCreated:
		more, err = q.AdminRecipients(ctx)
	}
	if err != nil {
		return nil, err
	}
	return q.ActiveIdentityIDs(ctx, append(out, more...)) // sorted, distinct
}

// send calls the sinks for every pending row outside any transaction.
func (d *Dispatcher) send(ctx context.Context, row db.Outbox, req db.Request) error {
	q := db.New(d.Store.Pool)
	pending, err := q.PendingDeliveries(ctx, row.ID)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range pending {
		i := slices.IndexFunc(d.Sinks, func(s notify.Sink) bool { return s.Channel() == p.Channel })
		if i < 0 {
			continue // ponytail: a sink removed from config leaves its rows PENDING; the message still completes
		}
		n := d.notification(row, req, p)
		serr := d.Sinks[i].Deliver(ctx, n)
		ev := map[string]any{"sink": p.Channel, "owner": d.Owner, "attempt": row.Attempts}
		if serr != nil {
			ev["error_class"] = observability.ErrClass(serr)
			errs = append(errs, fmt.Errorf("%s delivery %s: %w", p.Channel, p.ID, serr))
		}
		if err := q.MarkDelivery(ctx, db.MarkDeliveryParams{Ok: serr == nil, Evidence: jsonb(ev), ID: p.ID}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// maxReason bounds the reason a notification carries (links, not content).
const maxReason = 280

// sinkGrantStates are the grant states sent to external channels.
var sinkGrantStates = []string{"ACTIVE", "INVITED", "BLOCKED", "CANCELLED", "REVOKED", "REVOKE_OVERDUE"}

// payloadStr is the first non-empty string member of the outbox payload.
func payloadStr(row db.Outbox, keys ...string) string {
	var pl map[string]any
	_ = json.Unmarshal(row.Payload, &pl) // server-written payload
	for _, k := range keys {
		if v, ok := pl[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func (d *Dispatcher) notification(row db.Outbox, req db.Request, p db.PendingDeliveriesRow) notify.Notification {
	str := func(keys ...string) string { return payloadStr(row, keys...) }
	n := notify.Notification{DeliveryID: p.ID, Topic: row.Topic, RequestID: &req.ID, Status: str("status", "to", "state"),
		Recipient:     notify.Recipient{IdentityID: p.RecipientID, Email: p.Email, SlackUserID: p.SlackUserID},
		Reason:        str("reason", "reason_code"),
		Link:          strings.TrimSuffix(d.PublicURL, "/") + "/requests/" + req.ID.String(),
		SourceChannel: req.SourceChannel}
	if r := []rune(n.Reason); len(r) > maxReason {
		n.Reason = string(r[:maxReason-1]) + "..."
	}
	if req.ExternalEventID != nil {
		n.ExternalRef = *req.ExternalEventID
	}
	if g, err := uuid.Parse(str("grant_id")); err == nil {
		n.GrantID = &g
	} else if k, err := uuid.Parse(row.Key); err == nil && k != req.ID {
		n.GrantID = &k
	}
	return n
}

func (d *Dispatcher) fail(ctx context.Context, row db.Outbox, cause error) error {
	msg, class := cause.Error(), "TRANSIENT"
	giveUp := int(row.Attempts) >= d.MaxAttempts
	if giveUp {
		class = "PERMANENT"
	}
	_, err := db.New(d.Store.Pool).FailOutbox(ctx, db.FailOutboxParams{LastError: &msg, RetryClass: &class,
		BackoffSeconds: d.Backoff(int(row.Attempts)).Seconds(), GiveUp: giveUp, ID: row.ID, Owner: &d.Owner})
	if giveUp && err == nil {
		err = db.New(d.Store.Pool).FailPendingDeliveries(ctx, row.ID)
	}
	d.Log.Warn("outbox delivery failed", "outbox_id", row.ID, "attempts", row.Attempts, "give_up", giveUp, "error_class", observability.ErrClass(cause))
	return errors.Join(fmt.Errorf("outbox %s: %w", row.ID, cause), err)
}

// Run dispatches every poll until ctx ends; errors are logged, not fatal.
func (d *Dispatcher) Run(ctx context.Context, poll time.Duration) {
	d.defaults()
	if poll <= 0 {
		poll = time.Second
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		for {
			n, err := d.DispatchOnce(ctx)
			if err != nil && ctx.Err() == nil {
				d.Log.Error("outbox dispatch", "error", err)
			}
			if n == 0 || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
