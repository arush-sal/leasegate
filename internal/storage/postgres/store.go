// Package postgres is LeaseGate's PostgreSQL store: transactions, conditional
// state transitions over the sqlc queries in db/, and the guard.Store
// implementation over discovery and admin-selection evidence (ADR-0012).
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Store owns the connection pool.
type Store struct{ Pool *pgxpool.Pool }

// Open connects to dsn and pings it.
func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: open: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: ping: %w", err)
	}
	return &Store{Pool: pool}, nil
}

// InTx runs fn in one READ COMMITTED tx; rollback on error or panic. Callers
// lock entity rows (FOR UPDATE) before audit.Append.
func (s *Store) InTx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx, q *db.Queries) error) (err error) {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("postgres: begin: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
		}
	}()
	if err = fn(ctx, tx, db.New(tx)); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: commit: %w", err)
	}
	return nil
}

// RequestPatch carries the optional columns a request transition may set.
type RequestPatch struct{ StatusReason *string }

// GrantPatch carries the optional columns a grant transition may set. Nil
// fields keep the stored value. ActivatedAt also sets expires_at.
type GrantPatch struct {
	Reason                                   *domain.ReasonCode
	ActivatedAt, RevokeVerifiedAt, OverdueAt *time.Time
	EarlyRevoke                              *EarlyRevoke
}

// EarlyRevoke records a manual early revocation (FLOW-004).
type EarlyRevoke struct {
	At     time.Time
	By     uuid.UUID
	Reason string
}

// TransitionRequest moves request id from its stored state by ev, only if
// the stored version equals version. Errors: domain.ErrNotFound,
// domain.ErrIllegalTransition, domain.ErrConcurrentStateChanged.
func TransitionRequest(ctx context.Context, q *db.Queries, id uuid.UUID, version int32, ev domain.Event, by domain.ActorKind, p RequestPatch) (db.Request, error) {
	cur, err := q.GetRequest(ctx, id)
	if err != nil {
		return db.Request{}, notFound(err)
	}
	if cur.Version != version {
		return db.Request{}, fmt.Errorf("%w: request %s at version %d, not %d", domain.ErrConcurrentStateChanged, id, cur.Version, version)
	}
	to, err := domain.NextRequest(domain.RequestState(cur.Status), ev, by)
	if err != nil {
		return db.Request{}, err
	}
	r, err := q.UpdateRequestStatus(ctx, db.UpdateRequestStatusParams{
		ToStatus: string(to), StatusReason: p.StatusReason, ID: id, FromStatus: cur.Status, Version: version,
	})
	return r, raced(err, "request", id)
}

// TransitionGrant moves grant id from its stored state by ev, only if the
// stored version equals version. Same errors as TransitionRequest; DB CHECK
// violations (e.g. ACTIVE without ActivatedAt) are returned as is.
func TransitionGrant(ctx context.Context, q *db.Queries, id uuid.UUID, version int32, ev domain.Event, by domain.ActorKind, p GrantPatch) (db.Grant, error) {
	cur, err := q.GetGrant(ctx, id)
	if err != nil {
		return db.Grant{}, notFound(err)
	}
	if cur.Version != version {
		return db.Grant{}, fmt.Errorf("%w: grant %s at version %d, not %d", domain.ErrConcurrentStateChanged, id, cur.Version, version)
	}
	to, err := domain.NextGrant(domain.GrantState(cur.State), ev, by)
	if err != nil {
		return db.Grant{}, err
	}
	arg := db.UpdateGrantStateParams{
		ToState: string(to), ActivatedAt: p.ActivatedAt, RevokeVerifiedAt: p.RevokeVerifiedAt, OverdueAt: p.OverdueAt,
		ID: id, FromState: cur.State, Version: version,
	}
	if p.Reason != nil {
		r := string(*p.Reason)
		arg.ReasonCode = &r
	}
	if e := p.EarlyRevoke; e != nil {
		arg.EarlyRevokedAt, arg.EarlyRevokedBy, arg.EarlyRevokeReason = &e.At, &e.By, &e.Reason
	}
	g, err := q.UpdateGrantState(ctx, arg)
	return g, raced(err, "grant", id)
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %w", domain.ErrNotFound, err)
	}
	return err
}

// raced maps the zero-row result of a conditional UPDATE to ErrConcurrentStateChanged.
func raced(err error, kind string, id uuid.UUID) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %s %s changed concurrently", domain.ErrConcurrentStateChanged, kind, id)
	}
	return err
}
