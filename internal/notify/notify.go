// Package notify is the Phase 5 notification contract. The outbox
// dispatcher (internal/jobs) turns each outbox row into one Notification per
// recipient and sink, records a notification_deliveries row per
// (outbox, channel, recipient) and calls Sink.Deliver outside any database
// transaction: delivery is at least once, and DeliveryID is the sink's
// idempotency key. A notification carries state and a portal link only:
// never a token, credential, secret or approval-by-link URL.
package notify

import (
	"context"

	"github.com/google/uuid"
)

// Recipient is a verified identity and its channel addresses (empty = none).
type Recipient struct {
	IdentityID  uuid.UUID
	Email       string // identities.email
	SlackUserID string // active identity_mappings slack principal ("T<team>:U<user>")
}

// Notification is one message for one recipient on one sink.
type Notification struct {
	DeliveryID uuid.UUID // notification_deliveries.id
	Topic      string    // audit.Topic* outbox topic
	Recipient  Recipient
	RequestID  *uuid.UUID
	GrantID    *uuid.UUID
	Status     string // request status or grant state after the event
	Reason     string // visible reason (rejection, blocked code); may be empty
	Link       string // PublicURL + portal path; authenticated portal only
	// SourceChannel and ExternalRef are the request's intake (e.g. "jira" and
	// the issue key) so a tracking sink can update the originating ticket.
	SourceChannel string
	ExternalRef   string
}

// Sink delivers notifications on one channel.
type Sink interface {
	// Channel is the notification_deliveries.channel value: email | slack | jira.
	Channel() string
	// Deliver sends n. A nil error marks the delivery DELIVERED; an error is
	// retried with backoff. Sinks skip recipients without an address (nil).
	Deliver(ctx context.Context, n Notification) error
}
