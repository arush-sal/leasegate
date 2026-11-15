//go:build integration

package audit_test

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

var at = time.Date(2026, 11, 15, 12, 0, 0, 123456789, time.UTC)

func event(id uuid.UUID, action string, after any) audit.Event {
	return audit.Event{EntityType: "grant", EntityID: id, Action: action, ActorKind: domain.ActorWorker,
		Origin: audit.OriginWorker, Before: map[string]any{"state": "PLANNED"}, After: after, CorrelationID: "c1", OccurredAt: at}
}

func TestAppendAndVerifyChain(t *testing.T) {
	s := &postgres.Store{Pool: pgtest.Migrated(t)}
	ctx := context.Background()
	q := db.New(s.Pool)
	id := uuid.New()
	var last audit.Recorded
	for i, a := range []string{"grant.preflight", "grant.pass", "grant.applied"} {
		r, err := audit.Append(ctx, q, event(id, a, map[string]any{"state": a, "n": i, "nested": map[string]any{"z": 1, "a": 2}}))
		if err != nil {
			t.Fatal(err)
		}
		if r.Seq != int64(i+1) || !strings.HasPrefix(r.Hash, "sha256:") || r.Hash == last.Hash {
			t.Fatalf("append %d = %+v", i, r)
		}
		last = r
	}
	if _, err := audit.Append(ctx, q, event(uuid.New(), "other.entity", nil)); err != nil {
		t.Fatal(err)
	}
	if err := audit.VerifyChain(ctx, q, "grant", id); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}

	// Tamper as a superuser with the append-only trigger disabled.
	tamper := func(sql string) {
		t.Helper()
		if _, err := s.Pool.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool.Exec(ctx, sql, id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only`); err != nil {
			t.Fatal(err)
		}
	}
	tamper(`UPDATE audit_events SET payload = jsonb_set(payload, '{state}', '"ACTIVE"') WHERE entity_id=$1 AND seq=2`)
	if err := audit.VerifyChain(ctx, q, "grant", id); !errors.Is(err, audit.ErrChainBroken) {
		t.Fatalf("payload tamper not detected: %v", err)
	}
	tamper(`DELETE FROM audit_events WHERE entity_id=$1 AND seq=2`)
	if err := audit.VerifyChain(ctx, q, "grant", id); !errors.Is(err, audit.ErrChainBroken) {
		t.Fatalf("deletion not detected: %v", err)
	}
	if err := audit.VerifyChain(ctx, q, "grant", uuid.New()); err != nil {
		t.Errorf("empty chain: %v", err)
	}
}

func TestAppendValidatesAndRedacts(t *testing.T) {
	s := &postgres.Store{Pool: pgtest.Migrated(t)}
	ctx := context.Background()
	q := db.New(s.Pool)
	id := uuid.New()
	if _, err := audit.Append(ctx, q, audit.Event{EntityType: "grant", EntityID: id, Action: "x", ActorKind: domain.ActorWorker, Origin: audit.OriginWorker}); err == nil {
		t.Error("zero OccurredAt accepted (clock must be injected)")
	}
	if _, err := audit.Append(ctx, q, audit.Event{EntityID: id, Action: "x", ActorKind: domain.ActorWorker, Origin: audit.OriginWorker, OccurredAt: at}); err == nil {
		t.Error("missing entity type accepted")
	}
	after := map[string]any{"state": "ACTIVE", "session_token": "s3cr3t", "Nested": map[string]any{"client_secret": "x", "Password": "p"}}
	if _, err := audit.Append(ctx, q, event(id, "redact", after)); err != nil {
		t.Fatal(err)
	}
	var payload string
	if err := s.Pool.QueryRow(ctx, `SELECT payload::text FROM audit_events WHERE entity_id=$1`, id).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"s3cr3t", `"x"`, `"p"`} {
		if strings.Contains(payload, secret) {
			t.Errorf("payload leaks %s: %s", secret, payload)
		}
	}
	if !strings.Contains(payload, "ACTIVE") {
		t.Errorf("payload lost data: %s", payload)
	}
	if err := audit.VerifyChain(ctx, q, "grant", id); err != nil {
		t.Fatal(err)
	}
}

func TestOneTransaction(t *testing.T) {
	s := &postgres.Store{Pool: pgtest.Migrated(t)}
	ctx := context.Background()
	id := uuid.New()
	decision := uuid.New()
	write := func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := audit.RecordDecision(ctx, q, audit.DecisionRecord{ID: decision, Entrypoint: "data.leasegate.request.decision",
			Action: "request.create", BundleSHA256: "sha256:b", InputDigest: "sha256:i", Code: "DENY", Allow: false,
			Reasons: []string{"terraform protected"}, InputEvidence: map[string]any{"edge": "e"}, GuardResult: "DENY",
			GuardError: "guard: protected"}); err != nil {
			return err
		}
		ev := event(id, "request.denied", map[string]any{"code": "PROTECTED_TERRAFORM"})
		ev.DecisionID = &decision
		if _, err := audit.Append(ctx, q, ev); err != nil {
			return err
		}
		_, err := audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRequestDecided, Key: id.String(), Payload: map[string]any{"id": id}})
		return err
	}
	boom := errors.New("fault after audit")
	if err := s.InTx(ctx, func(ctx context.Context, tx pgx.Tx, q *db.Queries) error {
		if err := write(ctx, tx, q); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	count := func() (n int) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM outbox) + (SELECT count(*) FROM audit_events) + (SELECT count(*) FROM policy_decisions)`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 0 {
		t.Fatalf("rollback left %d rows", n)
	}
	if err := s.InTx(ctx, write); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 3 {
		t.Fatalf("commit wrote %d rows, want 3", n)
	}
	var topic, state string
	if err := s.Pool.QueryRow(ctx, `SELECT topic, state FROM outbox`).Scan(&topic, &state); err != nil || topic != audit.TopicRequestDecided || state != "PENDING" {
		t.Errorf("outbox row %s %s %v", topic, state, err)
	}
	var code, guardResult string
	var allow bool
	if err := s.Pool.QueryRow(ctx, `SELECT code, allow, guard_result FROM policy_decisions WHERE id=$1`, decision).Scan(&code, &allow, &guardResult); err != nil ||
		code != "DENY" || allow || guardResult != "DENY" {
		t.Errorf("decision row %s %v %s %v", code, allow, guardResult, err)
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE policy_decisions SET allow=true, code='ALLOW'`); err == nil {
		t.Error("policy decision rows must be append-only")
	}
}

func TestDecisionValidation(t *testing.T) {
	s := &postgres.Store{Pool: pgtest.Migrated(t)}
	q := db.New(s.Pool)
	ctx := context.Background()
	for name, r := range map[string]audit.DecisionRecord{
		"nil id":         {Entrypoint: "e", Action: "a", Code: "DENY", GuardResult: "SKIPPED"},
		"allow mismatch": {ID: uuid.New(), Entrypoint: "e", Action: "a", Code: "DENY", Allow: true, GuardResult: "PASS"},
		"bad guard":      {ID: uuid.New(), Entrypoint: "e", Action: "a", Code: "ALLOW", Allow: true, GuardResult: "MAYBE"},
	} {
		if err := audit.RecordDecision(ctx, q, r); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestOriginParity: audit.Origins equals the audit_events.origin CHECK.
func TestOriginParity(t *testing.T) {
	pool := pgtest.Migrated(t)
	var def string
	if err := pool.QueryRow(context.Background(), `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='audit_events_origin_check'`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(def, -1) {
		got = append(got, m[1])
	}
	slices.Sort(got)
	want := slices.Sorted(slices.Values(audit.Origins))
	if !slices.Equal(got, want) {
		t.Errorf("CHECK %v != Go %v", got, want)
	}
}
