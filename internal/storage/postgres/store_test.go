//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

func newStore(t *testing.T) *postgres.Store {
	t.Helper()
	return &postgres.Store{Pool: pgtest.Migrated(t)}
}

func identity(t *testing.T, q *db.Queries) db.Identity {
	t.Helper()
	id, err := q.UpsertIdentity(context.Background(), db.UpsertIdentityParams{
		Issuer: "https://dex.example", Subject: uuid.NewString(), ConnectorID: "google", Email: "alice@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func request(t *testing.T, q *db.Queries, who uuid.UUID) db.Request {
	t.Helper()
	deadline := time.Now().Add(time.Hour) // pending rows must carry an approval deadline
	r, err := q.InsertRequest(context.Background(), db.InsertRequestParams{
		RequesterID: who, BeneficiaryID: who, SourceChannel: "web", Provider: "mock", EdgeKey: "mock/s/edge/1",
		Entitlement: []byte(`{"kind":"k","permission":"read"}`), ScopeHash: "sha256:x", DurationSeconds: 3600,
		Status: string(domain.RequestPendingApproval), RequiredApprovers: []string{}, ApprovalExpiresAt: &deadline,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func grant(t *testing.T, q *db.Queries, req uuid.UUID) db.Grant {
	t.Helper()
	g, err := q.InsertGrant(context.Background(), db.InsertGrantParams{
		RequestID: req, Provider: "mock", EdgeKey: "mock/s/edge/1", Entitlement: []byte(`{}`),
		ApprovedDurationSeconds: 3600, ApprovedDiffHash: "sha256:x",
	})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestOpen(t *testing.T) {
	s, err := postgres.Open(context.Background(), pgtest.NewDB(t))
	if err != nil {
		t.Fatal(err)
	}
	s.Pool.Close()
	if _, err := postgres.Open(context.Background(), "postgres://nobody@127.0.0.1:1/x?connect_timeout=1"); err == nil {
		t.Error("Open must fail when the database is unreachable")
	}
}

func TestInTxRollsBack(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	boom := errors.New("boom")
	var created uuid.UUID
	err := s.InTx(ctx, func(_ context.Context, _ pgx.Tx, q *db.Queries) error {
		created = identity(t, q).ID
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("InTx err = %v", err)
	}
	if _, err := db.New(s.Pool).GetIdentity(ctx, created); err == nil {
		t.Fatal("row survived a failed transaction")
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("InTx swallowed a panic")
			}
		}()
		_ = s.InTx(ctx, func(_ context.Context, _ pgx.Tx, q *db.Queries) error {
			created = identity(t, q).ID
			panic("crash")
		})
	}()
	if _, err := db.New(s.Pool).GetIdentity(ctx, created); err == nil {
		t.Fatal("row survived a panicking transaction")
	}

	if err := s.InTx(ctx, func(_ context.Context, _ pgx.Tx, q *db.Queries) error {
		created = identity(t, q).ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.New(s.Pool).GetIdentity(ctx, created); err != nil {
		t.Fatalf("committed row missing: %v", err)
	}
}

func TestTransitionGrant(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	q := db.New(s.Pool)
	g := grant(t, q, request(t, q, identity(t, q).ID).ID)

	got, err := postgres.TransitionGrant(ctx, q, g.ID, g.Version, domain.EventPreflight, domain.ActorWorker, postgres.GrantPatch{})
	if err != nil || got.State != string(domain.GrantPreflight) || got.Version != g.Version+1 {
		t.Fatalf("preflight: %+v %v", got, err)
	}
	if _, err := postgres.TransitionGrant(ctx, q, g.ID, g.Version, domain.EventPass, domain.ActorWorker, postgres.GrantPatch{}); !errors.Is(err, domain.ErrConcurrentStateChanged) {
		t.Errorf("stale version: %v", err)
	}
	if _, err := postgres.TransitionGrant(ctx, q, g.ID, got.Version, domain.EventVerified, domain.ActorWorker, postgres.GrantPatch{}); !errors.Is(err, domain.ErrIllegalTransition) {
		t.Errorf("illegal event: %v", err)
	}
	if _, err := postgres.TransitionGrant(ctx, q, g.ID, got.Version, domain.EventPass, domain.ActorUser, postgres.GrantPatch{}); !errors.Is(err, domain.ErrIllegalTransition) {
		t.Errorf("wrong actor: %v", err)
	}
	if _, err := postgres.TransitionGrant(ctx, q, uuid.New(), 1, domain.EventPass, domain.ActorWorker, postgres.GrantPatch{}); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing grant: %v", err)
	}
	reason := domain.ReasonProviderUnavailable
	got, err = postgres.TransitionGrant(ctx, q, g.ID, got.Version, domain.EventPass, domain.ActorWorker, postgres.GrantPatch{Reason: &reason})
	if err != nil || got.ReasonCode == nil || *got.ReasonCode != string(reason) {
		t.Fatalf("pass: %+v %v", got, err)
	}
	got, err = postgres.TransitionGrant(ctx, q, g.ID, got.Version, domain.EventApplied, domain.ActorWorker, postgres.GrantPatch{})
	if err != nil {
		t.Fatal(err)
	}
	// ACTIVE without activated_at is refused by the database CHECK.
	if _, err := postgres.TransitionGrant(ctx, q, g.ID, got.Version, domain.EventVerified, domain.ActorWorker, postgres.GrantPatch{}); err == nil {
		t.Fatal("ACTIVE without activated_at accepted")
	}
	at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	got, err = postgres.TransitionGrant(ctx, q, g.ID, got.Version, domain.EventVerified, domain.ActorWorker, postgres.GrantPatch{ActivatedAt: &at})
	if err != nil || got.State != string(domain.GrantActive) || !got.ActivatedAt.Equal(at) || !got.ExpiresAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("verified: %+v %v", got, err)
	}
	who := identity(t, q).ID
	er := &postgres.EarlyRevoke{At: at.Add(time.Minute), By: who, Reason: "incident 42"}
	got, err = postgres.TransitionGrant(ctx, q, g.ID, got.Version, domain.EventRevoke, domain.ActorAdmin, postgres.GrantPatch{EarlyRevoke: er})
	if err != nil || got.EarlyRevokeReason == nil || *got.EarlyRevokeReason != "incident 42" || *got.EarlyRevokedBy != who {
		t.Fatalf("admin revoke: %+v %v", got, err)
	}
}

func TestTransitionGrantConcurrent(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	q := db.New(s.Pool)
	g := grant(t, q, request(t, q, identity(t, q).ID).ID)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = postgres.TransitionGrant(ctx, q, g.ID, g.Version, domain.EventPreflight, domain.ActorWorker, postgres.GrantPatch{})
		})
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, domain.ErrConcurrentStateChanged):
			t.Errorf("unexpected: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d concurrent transitions succeeded, want 1", ok)
	}
}

func TestTransitionRequest(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	q := db.New(s.Pool)
	r := request(t, q, identity(t, q).ID)
	if _, err := postgres.TransitionRequest(ctx, q, r.ID, r.Version, domain.EventTimeout, domain.ActorUser, postgres.RequestPatch{}); !errors.Is(err, domain.ErrIllegalTransition) {
		t.Errorf("user timeout: %v", err)
	}
	why := "not needed"
	got, err := postgres.TransitionRequest(ctx, q, r.ID, r.Version, domain.EventReject, domain.ActorUser, postgres.RequestPatch{StatusReason: &why})
	if err != nil || got.Status != string(domain.RequestRejected) || *got.StatusReason != why || got.Version != 2 {
		t.Fatalf("reject: %+v %v", got, err)
	}
	if _, err := postgres.TransitionRequest(ctx, q, r.ID, r.Version, domain.EventApprove, domain.ActorUser, postgres.RequestPatch{}); !errors.Is(err, domain.ErrConcurrentStateChanged) {
		t.Errorf("stale: %v", err)
	}
	if _, err := postgres.TransitionRequest(ctx, q, uuid.New(), 1, domain.EventApprove, domain.ActorUser, postgres.RequestPatch{}); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}
