package api

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// idempotencyTTL is how long a key's stored response is kept for replay. An
// expired key is a fresh write; SweepExpiredIdempotencyKeys removes the rest.
// ponytail: nothing schedules the sweep yet; run it from a periodic job once one exists.
const idempotencyTTL = 24 * time.Hour

// decode strictly reads a write body into v: unknown, miscased or duplicate
// members, wrong types and trailing data are INVALID_REQUEST (T-31). It
// returns the raw bytes for the idempotency hash.
func decode(r *http.Request, v any) ([]byte, error) {
	raw, err := io.ReadAll(r.Body)
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		return nil, errf(http.StatusRequestEntityTooLarge, domain.ErrCodeInvalidRequest, "body exceeds %d bytes", MaxBodyBytes)
	case err != nil:
		return nil, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "read body: %v", err)
	}
	if err := json.Unmarshal(raw, v, json.RejectUnknownMembers(true)); err != nil {
		return nil, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "body: %v", err)
	}
	return raw, nil
}

func pathID(r *http.Request) (uuid.UUID, error) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return uuid.Nil, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "id must be a UUID")
	}
	return id, nil
}

// found maps a missing row to domain.ErrNotFound.
func found(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %w", domain.ErrNotFound, err)
	}
	return err
}

// op is one idempotent write: (actor, Idempotency-Key, type) and the request hash.
type op struct {
	actor             uuid.UUID
	key, typ, hash    string
	correlation, path string
	// Channel intake (Phase 5): zero for the portal.
	origin     string     // audit origin; "" = web
	channel    string     // requests.source_channel; "" = web
	externalID *string    // requests.external_event_id
	extends    *uuid.UUID // requests.extends_grant_id (grant extension)
}

func newOp(r *http.Request, p session.Principal, typ string, raw []byte) op {
	return opFor(p, r.Header.Get("Idempotency-Key"), typ, r.URL.Path, observability.CorrelationID(r.Context()), raw)
}

// opFor is an op for a path that need not be an HTTP route (channel calls
// use "channel:<c>/<op>").
func opFor(p session.Principal, key, typ, path, correlation string, raw []byte) op {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n", typ, path)
	h.Write(raw)
	return op{actor: p.IdentityID, key: key, typ: typ, hash: fmt.Sprintf("sha256:%x", h.Sum(nil)), correlation: correlation, path: path}
}

// replay writes the stored response for a completed key (true), or rejects
// the key reused with another body. It runs before any authorization so a
// retry never re-evaluates or re-records.
func (s *server) replay(ctx context.Context, w http.ResponseWriter, o op) (bool, error) {
	acc, done, err := s.replayed(ctx, o)
	if done && err == nil {
		writeJSON(w, http.StatusAccepted, acc)
	}
	return done, err
}

// replayed is replay without a ResponseWriter: the stored 202 body.
func (s *server) replayed(ctx context.Context, o op) (accepted, bool, error) {
	row, err := db.New(s.d.Store.Pool).GetIdempotencyKey(ctx, db.GetIdempotencyKeyParams{
		ActorID: o.actor, IdempotencyKey: o.key, OperationType: o.typ, Now: s.d.Now()})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return accepted{}, false, nil
	case err != nil:
		return accepted{}, false, err
	}
	acc, err := stored(o, row.RequestHash, row.ResponseStatus, row.ResponseBody)
	return acc, true, err
}

// stored decodes a completed key's response (always 202). response_body is
// jsonb (normalized); re-encoding through accepted makes a replay
// byte-identical to the original response.
func stored(o op, hash string, status *int32, body []byte) (accepted, error) {
	if hash != o.hash {
		return accepted{}, errIdempotencyConflict
	}
	if status == nil { // claim and completion share one tx; defensive only
		return accepted{}, errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "operation still in progress")
	}
	var acc accepted
	err := json.Unmarshal(body, &acc)
	return acc, err
}

// accepted is every write's 202 body. The operation is the idempotency
// record; status_url reports the entity's current state (spec 10).
type accepted struct {
	OperationID uuid.UUID  `json:"operation_id"`
	StatusURL   string     `json:"status_url"`
	Status      string     `json:"status"`
	RequestID   *uuid.UUID `json:"request_id,omitempty"`
	GrantID     *uuid.UUID `json:"grant_id,omitempty"`
	EntityID    *uuid.UUID `json:"entity_id,omitempty"` // configuration writes: the scope, resource or mapping
	// RequiredApprovers is who may approve a new PENDING_APPROVAL request (request create only).
	RequiredApprovers []string `json:"required_approvers,omitempty"`
	// Outcome and Counts: admin recovery writes only (rc.6).
	Outcome string        `json:"outcome,omitempty"`
	Counts  *endAllCounts `json:"counts,omitempty"`
}

var errReplay = errors.New("api: idempotency key already claimed")

// errActorDisabled: the actor was disabled (end-all) after authorization, before the write committed.
var errActorDisabled = errors.New("api: actor identity is disabled")

type txFunc func(ctx context.Context, tx pgx.Tx, q *db.Queries) (accepted, error)

// commit claims the key and runs fn in ONE transaction; the stored 202 is
// written in the same transaction, so a fault anywhere leaves nothing.
func (s *server) commit(ctx context.Context, w http.ResponseWriter, o op, fn txFunc) error {
	acc, err := s.commitAcc(ctx, o, fn)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusAccepted, acc)
	return nil
}

// commitAcc is commit without a ResponseWriter (portal handlers and channels.Core).
func (s *server) commitAcc(ctx context.Context, o op, fn txFunc) (accepted, error) {
	var acc accepted
	var claimed db.ClaimIdempotencyKeyRow
	err := s.d.Store.InTx(ctx, func(ctx context.Context, tx pgx.Tx, q *db.Queries) error {
		now := s.d.Now()
		if err := q.DeleteExpiredIdempotencyKey(ctx, db.DeleteExpiredIdempotencyKeyParams{ActorID: o.actor, IdempotencyKey: o.key,
			OperationType: o.typ, Now: now}); err != nil {
			return err
		}
		var err error
		claimed, err = q.ClaimIdempotencyKey(ctx, db.ClaimIdempotencyKeyParams{ActorID: o.actor, IdempotencyKey: o.key,
			OperationType: o.typ, RequestHash: o.hash, ExpiresAt: now.Add(idempotencyTTL)})
		if err != nil {
			return err
		}
		if !claimed.Inserted { // a concurrent duplicate committed first
			return errReplay
		}
		switch st, err := q.ActorStatusForShare(ctx, o.actor); {
		case err != nil:
			return err
		case st != "active":
			return errActorDisabled
		}
		if acc, err = fn(ctx, tx, q); err != nil {
			return err
		}
		acc.OperationID, acc.StatusURL = claimed.ID, "/api/v1/operations/"+claimed.ID.String()
		body, err := json.Marshal(acc, json.Deterministic(true))
		if err != nil {
			return err
		}
		status := int32(http.StatusAccepted)
		return q.CompleteIdempotencyKey(ctx, db.CompleteIdempotencyKeyParams{ID: claimed.ID, ResponseStatus: &status, ResponseBody: body})
	})
	if errors.Is(err, errReplay) {
		return stored(o, claimed.RequestHash, claimed.ResponseStatus, claimed.ResponseBody)
	}
	return acc, err
}

// event builds an audit event by p for this request.
func (s *server) event(o op, p session.Principal, kind domain.ActorKind, entity string, id uuid.UUID, action string) audit.Event {
	origin := o.origin
	if origin == "" {
		origin = audit.OriginWeb
	}
	return audit.Event{EntityType: entity, EntityID: id, Action: action, ActorID: &p.IdentityID, ActorKind: kind,
		Origin: origin, CorrelationID: o.correlation, OccurredAt: s.d.Now()}
}

// denied records the decision and a denial audit event on entity in their
// own transaction, then returns authzErr for the response (T-28). A failure
// to record is logged; the denial stands either way.
func (s *server) denied(ctx context.Context, o op, p session.Principal, kind domain.ActorKind, d policy.Decision, authzErr error,
	entity string, id uuid.UUID, action string) error {
	rec := d.Record(&p.IdentityID, authzErr)
	_, code := classify(authzErr)
	err := s.d.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := lock(ctx, q, entity, id); err != nil {
			return err
		}
		if err := audit.RecordDecision(ctx, q, rec); err != nil {
			return err
		}
		e := s.event(o, p, kind, entity, id, action+".denied")
		e.DecisionID, e.Reason = &rec.ID, authzErr.Error()
		e.After = map[string]any{"code": code, "decision_id": rec.ID, "policy_code": rec.Code, "guard_result": rec.GuardResult}
		_, err := audit.Append(ctx, q, e)
		return err
	})
	if err != nil {
		s.d.Logger.ErrorContext(ctx, "api: record denial", "error_class", observability.ErrClass(err), "correlation_id", o.correlation)
	}
	s.count(code, rec.Code)
	return authzErr
}

// lock serializes audit appends on one entity chain.
func lock(ctx context.Context, q *db.Queries, entity string, id uuid.UUID) error {
	var err error
	switch entity {
	case "identity":
		_, err = q.LockIdentity(ctx, id)
	case "request":
		_, err = q.GetRequestForUpdate(ctx, id)
	case "grant":
		_, err = q.GetGrantForUpdate(ctx, id)
	default:
		err = fmt.Errorf("api: no lock for entity %q", entity)
	}
	return found(err)
}

func (s *server) count(code domain.ErrorCode, policyCode string) {
	m := s.d.Metrics
	if m == nil {
		return
	}
	switch code {
	case domain.ErrCodePolicyEvaluationError:
		m.OPADecisionErrors.Inc()
	case domain.ErrCodeProtectedTerraform:
		m.TerraformBlocks.Inc()
	case domain.ErrCodeOwnershipUnknown:
		m.OwnershipUnknownBlocks.Inc()
	}
	if policyCode == string(policy.CodeDeny) {
		m.OPADenials.Inc()
	}
}

func (o op) sourceChannel() string {
	if o.channel == "" {
		return "web"
	}
	return o.channel
}
