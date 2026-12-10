// Package audit writes LeaseGate's tamper-evident audit chain, transactional
// outbox messages and policy decision records. Every mutation calls the state
// change, RecordDecision, Append and Emit (plus River InsertTx when work is
// needed) inside ONE postgres.Store.InTx; denials record decision + audit in
// their own transaction (T-28).
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Origins (audit_events.origin CHECK parity).
const (
	OriginWeb        = "web"
	OriginAPI        = "api"
	OriginWorker     = "worker"
	OriginReconciler = "reconciler"
	OriginDetector   = "detector"
	OriginSlack      = "slack"  // Phase 5: signed Slack command or interaction
	OriginJira       = "jira"   // Phase 5: authenticated Jira webhook
	OriginConfig     = "config" // declarative scopes file applied by `leasegate migrate`
)

// Origins lists every origin.
var Origins = []string{OriginWeb, OriginAPI, OriginWorker, OriginReconciler, OriginDetector, OriginSlack, OriginJira, OriginConfig}

// Outbox topics.
const (
	TopicGrantStateChanged = "grant.state_changed"
	TopicRequestDecided    = "request.decided"
	TopicEmergencyCreated  = "emergency.created"
	TopicRevokeOverdue     = "revoke.overdue"
	// TopicGrantAtRisk alerts on a grant held before ACTIVE where access may
	// exist with no expiry clock running (VERIFY_TIMEOUT, AMBIGUOUS_OWNERSHIP).
	TopicGrantAtRisk = "grant.at_risk"
	// TopicApprovalReminder reminds required approvers of a PENDING_APPROVAL
	// request (FLOW-002); payload {request_id, approval_expires_at}.
	TopicApprovalReminder = "request.approval_reminder"
	// TopicRequestTimedOut reports PENDING_APPROVAL -> TIMED_OUT; payload {request_id, status}.
	TopicRequestTimedOut = "request.timed_out"
)

// ErrChainBroken reports a missing, reordered or altered audit event.
var ErrChainBroken = errors.New("audit: hash chain broken")

// ErrInvalidEvent reports an event or decision missing required fields.
var ErrInvalidEvent = errors.New("audit: invalid event")

// Event is one audit record. Before/After are stored as sha256 digests;
// After is also stored (redacted) as the payload.
type Event struct {
	EntityType    string
	EntityID      uuid.UUID
	Action        string
	ActorID       *uuid.UUID
	ActorKind     domain.ActorKind
	Origin        string // web|api|worker|reconciler|detector
	Before, After any
	DecisionID    *uuid.UUID
	CorrelationID string
	Reason        string
	OccurredAt    time.Time // injected clock; required
}

// Recorded is the stored position of an appended event.
type Recorded struct {
	Seq  int64
	Hash string
}

// record is the hashed form; it must be rebuildable from a stored row.
type record struct {
	EntityType    string     `json:"entity_type"`
	EntityID      uuid.UUID  `json:"entity_id"`
	Seq           int64      `json:"seq"`
	ActorID       *uuid.UUID `json:"actor_id"`
	ActorKind     string     `json:"actor_kind"`
	Origin        string     `json:"origin"`
	Action        string     `json:"action"`
	Reason        string     `json:"reason"`
	BeforeDigest  *string    `json:"before_digest"`
	AfterDigest   *string    `json:"after_digest"`
	Payload       any        `json:"payload"`
	DecisionID    *uuid.UUID `json:"decision_id"`
	CorrelationID string     `json:"correlation_id"`
	OccurredAt    string     `json:"occurred_at"`
}

func (r record) hash(prev string) (string, error) {
	b, err := json.Marshal(r, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(b)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// Append adds e to its entity's chain: seq = last+1 and hash =
// sha256(prev_hash || deterministic JSON of the event and seq). Callers lock
// the entity row first so concurrent appends cannot race for a seq.
func Append(ctx context.Context, q *db.Queries, e Event) (Recorded, error) {
	if e.EntityType == "" || e.EntityID == uuid.Nil || e.Action == "" || e.OccurredAt.IsZero() ||
		!slices.Contains(domain.ActorKinds, e.ActorKind) || !slices.Contains(Origins, e.Origin) {
		return Recorded{}, fmt.Errorf("%w: entity, action, actor kind, origin and OccurredAt required", ErrInvalidEvent)
	}
	before, err := digest(e.Before)
	if err != nil {
		return Recorded{}, err
	}
	after, err := digest(e.After)
	if err != nil {
		return Recorded{}, err
	}
	payload := redact(e.After)
	prev, seq := "", int64(1)
	last, err := q.LastAuditEvent(ctx, db.LastAuditEventParams{EntityType: e.EntityType, EntityID: e.EntityID})
	switch {
	case err == nil:
		prev, seq = last.Hash, last.Seq+1
	case !errors.Is(err, pgx.ErrNoRows):
		return Recorded{}, err
	}
	at := e.OccurredAt.UTC().Truncate(time.Microsecond) // timestamptz precision
	r := record{e.EntityType, e.EntityID, seq, e.ActorID, string(e.ActorKind), e.Origin, e.Action, e.Reason,
		before, after, payload, e.DecisionID, e.CorrelationID, at.Format(time.RFC3339Nano)}
	h, err := r.hash(prev)
	if err != nil {
		return Recorded{}, err
	}
	raw, err := json.Marshal(payload, json.Deterministic(true))
	if err != nil {
		return Recorded{}, err
	}
	if _, err := q.InsertAuditEvent(ctx, db.InsertAuditEventParams{
		EntityType: e.EntityType, EntityID: e.EntityID, Seq: seq, ActorID: e.ActorID, ActorKind: string(e.ActorKind),
		Origin: e.Origin, Action: e.Action, Reason: e.Reason, BeforeDigest: before, AfterDigest: after, Payload: raw,
		DecisionID: e.DecisionID, CorrelationID: e.CorrelationID, PrevHash: prev, Hash: h, OccurredAt: at,
	}); err != nil {
		return Recorded{}, fmt.Errorf("audit: append: %w", err)
	}
	return Recorded{Seq: seq, Hash: h}, nil
}

// VerifyChain recomputes every hash of one entity's chain.
func VerifyChain(ctx context.Context, q *db.Queries, entityType string, id uuid.UUID) error {
	rows, err := q.ListAuditEvents(ctx, db.ListAuditEventsParams{EntityType: entityType, EntityID: id})
	if err != nil {
		return err
	}
	prev := ""
	for i, row := range rows {
		if row.Seq != int64(i+1) || row.PrevHash != prev {
			return fmt.Errorf("%w: %s %s seq %d (position %d)", ErrChainBroken, entityType, id, row.Seq, i+1)
		}
		var payload any
		if err := json.Unmarshal(row.Payload, &payload); err != nil {
			return fmt.Errorf("%w: seq %d payload: %w", ErrChainBroken, row.Seq, err)
		}
		r := record{row.EntityType, row.EntityID, row.Seq, row.ActorID, row.ActorKind, row.Origin, row.Action, row.Reason,
			row.BeforeDigest, row.AfterDigest, payload, row.DecisionID, row.CorrelationID,
			row.OccurredAt.UTC().Format(time.RFC3339Nano)}
		h, err := r.hash(prev)
		if err != nil {
			return err
		}
		if h != row.Hash {
			return fmt.Errorf("%w: %s %s seq %d hash mismatch", ErrChainBroken, entityType, id, row.Seq)
		}
		prev = row.Hash
	}
	return nil
}

// Message is one transactional outbox entry.
type Message struct {
	Topic, Key string
	Payload    any
}

// Emit writes m to the outbox in the caller's transaction.
func Emit(ctx context.Context, q *db.Queries, m Message) (uuid.UUID, error) {
	if m.Topic == "" {
		return uuid.Nil, fmt.Errorf("%w: topic required", ErrInvalidEvent)
	}
	b, err := json.Marshal(redact(m.Payload), json.Deterministic(true))
	if err != nil {
		return uuid.Nil, err
	}
	return q.InsertOutbox(ctx, db.InsertOutboxParams{Topic: m.Topic, Key: m.Key, Payload: b})
}

// DecisionRecord is one policy decision plus the Go guard outcome (spec 7.4).
type DecisionRecord struct {
	ID                                                  uuid.UUID
	Entrypoint, Action, BundleSHA256, InputDigest, Code string
	Allow                                               bool
	Reasons                                             []string
	InputEvidence                                       any
	EvalError                                           string
	GuardResult                                         string // PASS|DENY|SKIPPED
	GuardError                                          string
	ActorID                                             *uuid.UUID
}

// RecordDecision stores r (append-only). ID is the server decision ID.
func RecordDecision(ctx context.Context, q *db.Queries, r DecisionRecord) error {
	if r.ID == uuid.Nil || r.Entrypoint == "" || r.Action == "" || r.Allow != (r.Code == "ALLOW") ||
		!slices.Contains([]string{"PASS", "DENY", "SKIPPED"}, r.GuardResult) {
		return fmt.Errorf("%w: decision id, entrypoint, action, consistent code/allow and guard result required", ErrInvalidEvent)
	}
	ev, err := json.Marshal(redact(r.InputEvidence), json.Deterministic(true))
	if err != nil {
		return err
	}
	if r.Reasons == nil {
		r.Reasons = []string{}
	}
	return q.InsertPolicyDecision(ctx, db.InsertPolicyDecisionParams{
		ID: r.ID, Entrypoint: r.Entrypoint, Action: r.Action, ActorID: r.ActorID, InputEvidence: ev,
		InputDigest: r.InputDigest, BundleSha256: r.BundleSHA256, Code: r.Code, Allow: r.Allow, Reasons: r.Reasons,
		EvalError: nonEmpty(r.EvalError), GuardResult: r.GuardResult, GuardError: nonEmpty(r.GuardError),
	})
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// digest is "sha256:<hex>" of the deterministic JSON of v, or nil for nil.
func digest(v any) (*string, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	s := fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	return &s, nil
}

// canonical round-trips v through generic JSON so the hashed form equals what
// jsonb gives back (key order, number and escape normalization).
func canonical(v any) (any, error) {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

var sensitive = []string{"token", "secret", "password", "cookie", "authorization", "verifier", "nonce", "database_url"}

// redact replaces values under sensitive keys (any depth, case-insensitive).
func redact(v any) any {
	c, err := canonical(v)
	if err != nil {
		return v // marshal error surfaces at the caller's own Marshal
	}
	return scrub(c)
}

func scrub(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			lk := strings.ToLower(k)
			if slices.ContainsFunc(sensitive, func(s string) bool { return strings.Contains(lk, s) }) {
				t[k] = "[REDACTED]"
				continue
			}
			t[k] = scrub(x)
		}
	case []any:
		for i, x := range t {
			t[i] = scrub(x)
		}
	}
	return v
}
