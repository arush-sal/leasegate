//go:build integration

package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

// A write that passed authorization must not commit once its actor was
// disabled (end-all racing an approval): commitAcc re-checks under lock.
func TestCommitRefusesDisabledActor(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Migrated(t)
	var id uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO identities (issuer, subject, connector_id, email, status)
		VALUES ('https://dex.test', 'bob', 'google', 'bob@example.com', 'disabled') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	s := &server{d: Deps{Store: &postgres.Store{Pool: pool}, Now: time.Now}}
	ran := false
	_, err := s.commitAcc(ctx, op{actor: id, key: "k1", typ: "test", hash: "h"}, func(context.Context, pgx.Tx, *db.Queries) (accepted, error) {
		ran = true
		return accepted{}, nil
	})
	if err == nil || ran {
		t.Fatalf("disabled actor's write committed: err=%v ran=%v", err, ran)
	}
	if !errors.Is(err, errActorDisabled) {
		t.Fatalf("err = %v, want errActorDisabled", err)
	}
}
