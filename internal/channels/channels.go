// Package channels is the Phase 5 contract between the Slack and Jira intake
// handlers (internal/channels/slack, internal/channels/jira) and the request
// lifecycle core (api.NewCore). A channel authenticates the HTTP call
// (signature or shared secret), maps the external user to a verified
// LeaseGate principal through Identities, and then calls Core, which runs the
// same OPA + Go guard path as the portal. A channel never decides policy and
// never trusts a display name or email from a payload.
package channels

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
)

// Channel is a request intake channel (requests.source_channel, audit origin).
type Channel string

// Channels.
const (
	Slack Channel = "slack"
	Jira  Channel = "jira"
)

// Intake identifies one channel call for dedupe, idempotency and audit.
type Intake struct {
	Channel Channel
	// ExternalEventID is requests.external_event_id, unique per channel:
	// the Slack trigger_id of the command, or the Jira issue key.
	ExternalEventID string
	// IdempotencyKey is the operation key (1-200 printable ASCII), prefixed by
	// the channel, e.g. "slack:<trigger_id>" or "jira:<webhook id>".
	IdempotencyKey string
	CorrelationID  string
}

// RequestInput is a channel request. Channels request catalog items only;
// the core derives the edge for the actor's own mapped principal (the
// beneficiary is always the actor).
type RequestInput struct {
	CatalogID       string
	DurationSeconds *int64 // nil = the default (6 h)
	Reason          string
}

// Decision is an approve or reject from a channel (Slack only; Jira never
// approves). Reject requires a non-blank Reason.
type Decision struct {
	Approve                  bool
	Version                  int32
	Reason                   string
	ApprovedDurationSeconds  int64 // 0 = as requested
	AcknowledgedReviewDigest string
}

// Result is the accepted write (the API's 202 body).
type Result struct {
	OperationID uuid.UUID
	Status      string
	RequestID   *uuid.UUID
	GrantID     *uuid.UUID
}

// RequestStatus is what a channel may show about a request the principal can see.
type RequestStatus struct {
	ID           uuid.UUID
	Version      int32
	Status       string
	StatusReason string // rejection reason or blocked reason code
	Provider     string
	EdgeKey      string
	GrantID      *uuid.UUID
	GrantState   string
	Link         string // portal URL for the request; never a token
}

// Core is the lifecycle core (api.NewCore). Every method authorizes p
// server side exactly like the matching portal endpoint.
type Core interface {
	Submit(ctx context.Context, p session.Principal, in Intake, b RequestInput) (Result, error)
	Decide(ctx context.Context, p session.Principal, in Intake, requestID uuid.UUID, d Decision) (Result, error)
	Status(ctx context.Context, p session.Principal, requestID uuid.UUID) (RequestStatus, error)
}

// Identities maps an external user to its verified principal.
type Identities interface {
	// Resolve returns the principal bound to externalID (Slack "T<team>:U<user>",
	// Jira accountId) by an active identity_mappings row, with roles and groups
	// evaluated now. ErrUnlinked when no active verified mapping or the
	// identity is disabled.
	Resolve(ctx context.Context, c Channel, externalID string) (session.Principal, error)
}

// ErrUnlinked means the external user has no active verified LeaseGate mapping.
var ErrUnlinked = errors.New("channels: external user is not linked to a verified identity")

// Error is a Core failure safe to show in a channel message.
type Error struct {
	Code    domain.ErrorCode
	Message string
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }
