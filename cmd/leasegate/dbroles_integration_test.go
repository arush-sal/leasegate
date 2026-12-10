//go:build integration

package main

import (
	"context"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

type pingArgs struct{}

func (pingArgs) Kind() string { return "dbroles_ping" }

type pingWorker struct{ river.WorkerDefaults[pingArgs] }

func (pingWorker) Work(context.Context, *river.Job[pingArgs]) error { return nil }

// twoRoles creates a database owned by a fresh owner role plus a fresh login app role, and returns
// the owner DSN, the app DSN and the app role name. Roles are dropped after the database.
func twoRoles(t *testing.T) (ownerDSN, appDSN, app string) {
	t.Helper()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, os.Getenv(pgtest.EnvDSN))
	if err != nil {
		t.Fatal(err)
	}
	sfx := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	owner, app, pw := "lgt_owner_"+sfx, "lgt_app_"+sfx, "pw"+sfx
	for _, r := range []string{owner, app} {
		if _, err := admin.Exec(ctx, "CREATE ROLE "+r+" LOGIN PASSWORD '"+pw+"'"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { // registered before NewDB's cleanup, so it runs after the database is dropped
		for _, r := range []string{app, owner} {
			if _, err := admin.Exec(ctx, "DROP ROLE IF EXISTS "+r); err != nil {
				t.Logf("drop role %s: %v", r, err)
			}
		}
		_ = admin.Close(ctx)
	})
	dsn := pgtest.NewDB(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "ALTER DATABASE "+strings.TrimPrefix(u.Path, "/")+" OWNER TO "+owner); err != nil {
		t.Fatal(err)
	}
	as := func(r string) string { u.User = url.UserPassword(r, pw); return u.String() }
	return as(owner), as(app), app
}

func prodEnv(t *testing.T, dsn string) {
	t.Helper()
	for k, v := range map[string]string{
		"LEASEGATE_ENV": "production", "LEASEGATE_DATABASE_URL": dsn, "LEASEGATE_PUBLIC_URL": "https://lg.example.com",
		"LEASEGATE_PROVIDERS_MODE": "none", "LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY": strings.Repeat("k", 40),
		"LEASEGATE_OIDC_ISSUER": "http://127.0.0.1:1", "LEASEGATE_DIRECTORY_MODE": "google",
	} {
		t.Setenv(k, v)
	}
}

// Owner migrates and grants; the app role can run LeaseGate (audit append, River jobs, mutable DML)
// but cannot rewrite or unprotect the append-only tables; doctor tells the two apart in production.
func TestDatabaseRoles(t *testing.T) {
	ownerDSN, appDSN, app := twoRoles(t)
	devEnv(t, ownerDSN, "http://127.0.0.1:1")
	t.Setenv("LEASEGATE_DATABASE_APP_ROLE", app)
	ctx := context.Background()
	for i := range 2 { // idempotent
		if code, out := runCmd("migrate"); code != 0 {
			t.Fatalf("migrate #%d: %d %q", i+1, code, out)
		}
		if i == 0 { // a broader grant left over from earlier must be revoked by the next migrate
			c, err := pgx.Connect(ctx, ownerDSN)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Exec(ctx, "GRANT ALL ON ALL TABLES IN SCHEMA public TO "+app+"; GRANT CREATE ON SCHEMA public TO "+app+
				"; GRANT CREATE ON DATABASE "+strings.TrimPrefix(mustURL(t, ownerDSN).Path, "/")+" TO "+app)
			_ = c.Close(ctx)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// Normal writes through the real store code.
	q := db.New(pool)
	id, err := q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: "https://dex.test", Subject: "alice",
		ConnectorID: "google", Email: "alice@example.com"})
	if err != nil {
		t.Fatalf("upsert identity: %v", err)
	}
	ev := audit.Event{EntityType: "identity", EntityID: id.ID, Action: "test.append", ActorKind: domain.ActorSystem,
		Origin: audit.OriginWorker, OccurredAt: time.Now()}
	for range 2 {
		if _, err := audit.Append(ctx, q, ev); err != nil {
			t.Fatalf("audit append: %v", err)
		}
	}
	if err := audit.VerifyChain(ctx, q, "identity", id.ID); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`INSERT INTO outbox (topic, key, payload) VALUES ('t', 'k', '{}')`,
		`UPDATE outbox SET attempts = attempts + 1`,
		`DELETE FROM outbox`,
	} {
		if _, err := pool.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}

	// River: a real client (leader election, fetch, complete) on the app role.
	workers := river.NewWorkers()
	river.AddWorker(workers, pingWorker{})
	rc, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Workers: workers,
		Queues: map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 1}}, FetchPollInterval: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done, cancelSub := rc.Subscribe(river.EventKindJobCompleted, river.EventKindJobFailed)
	defer cancelSub()
	if err := rc.Start(ctx); err != nil {
		t.Fatalf("river start: %v", err)
	}
	if _, err := rc.Insert(ctx, pingArgs{}, nil); err != nil {
		t.Fatalf("river insert: %v", err)
	}
	select {
	case e := <-done:
		if e.Kind != river.EventKindJobCompleted {
			t.Fatalf("river job: %s", e.Kind)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("river job never completed")
	}
	stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := rc.Stop(stopCtx); err != nil {
		t.Fatal(err)
	}

	// Denied: privilege errors, not the trigger's "append-only" error.
	for _, s := range []string{
		`UPDATE audit_events SET reason = 'x'`,
		`DELETE FROM audit_events`,
		`TRUNCATE audit_events`,
		`UPDATE policy_decisions SET eval_error = 'x'`,
		`DELETE FROM policy_decisions`,
		`INSERT INTO goose_db_version (version_id, is_applied) VALUES (99999, true)`,
		`DELETE FROM river_migration`,
		`ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only`,
		`ALTER TABLE outbox ADD COLUMN x int`,
		`DROP TABLE audit_events`,
		`CREATE TABLE sneaky (id int)`,
		`CREATE SCHEMA sneaky`,
	} {
		_, err := pool.Exec(ctx, s)
		if err == nil || (!strings.Contains(err.Error(), "permission denied") && !strings.Contains(err.Error(), "must be owner")) {
			t.Errorf("%s: want privilege error, got %v", s, err)
		}
	}

	// The append-only set is derived from the schema; any other DELETE trigger means a new
	// append-only mechanism the grants do not know about.
	ao, err := jobs.AppendOnlyTables(ctx, pool)
	if err != nil || !slices.Equal(ao, []string{"audit_events", "policy_decisions"}) {
		t.Fatalf("append-only tables %v %v", ao, err)
	}
	var other []string
	if err := pgxscan(ctx, pool, &other, `SELECT tgrelid::regclass::text FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
		WHERE NOT t.tgisinternal AND t.tgtype & 8 <> 0 AND p.proname <> 'reject_mutation'`); err != nil || len(other) > 0 {
		t.Fatalf("DELETE triggers outside reject_mutation: %v %v", other, err)
	}

	// Doctor in production: app role passes, owner fails unless explicitly allowed; dev only warns.
	doctorRole := func(dsn string, env map[string]string) string {
		t.Helper()
		prodEnv(t, dsn)
		t.Setenv("LEASEGATE_DATABASE_ALLOW_OWNER_ROLE", "false")
		for k, v := range env {
			t.Setenv(k, v)
		}
		_, out := runCmd("doctor")
		for l := range strings.Lines(out) {
			if strings.Contains(l, "database-role") {
				return l
			}
		}
		t.Fatalf("no database-role line:\n%s", out)
		return ""
	}
	if l := doctorRole(appDSN, nil); !strings.HasPrefix(l, "PASS") {
		t.Errorf("app role: %s", l)
	}
	if l := doctorRole(ownerDSN, nil); !strings.HasPrefix(l, "FAIL") || !strings.Contains(l, "LEASEGATE_DATABASE_APP_ROLE") {
		t.Errorf("owner role: %s", l)
	}
	if l := doctorRole(ownerDSN, map[string]string{"LEASEGATE_DATABASE_ALLOW_OWNER_ROLE": "true"}); !strings.HasPrefix(l, "WARN") {
		t.Errorf("owner role allowed: %s", l)
	}
	if l := doctorRole(ownerDSN, map[string]string{"LEASEGATE_ENV": "dev", "LEASEGATE_PUBLIC_URL": "http://127.0.0.1:8080",
		"LEASEGATE_PROVIDERS_MODE": "mock", "LEASEGATE_DIRECTORY_MODE": "static"}); !strings.HasPrefix(l, "WARN") {
		t.Errorf("owner role in dev: %s", l)
	}
}

// migrate refuses an app role that could act as a table owner (grants would be meaningless).
func TestMigrateRejectsOwnerAsAppRole(t *testing.T) {
	ownerDSN, _, _ := twoRoles(t)
	devEnv(t, ownerDSN, "http://127.0.0.1:1")
	if code, out := runCmd("migrate"); code != 0 {
		t.Fatalf("migrate: %q", out)
	}
	u, _ := url.Parse(ownerDSN)
	t.Setenv("LEASEGATE_DATABASE_APP_ROLE", u.User.Username())
	if code, out := runCmd("migrate"); code == 0 || !strings.Contains(out, "owner") {
		t.Fatalf("migrate with owner as app role: %d %q", code, out)
	}
}

func pgxscan(ctx context.Context, pool *pgxpool.Pool, out *[]string, sql string) error {
	rows, err := pool.Query(ctx, sql)
	if err != nil {
		return err
	}
	*out, err = pgx.CollectRows(rows, pgx.RowTo[string])
	return err
}

func mustURL(t *testing.T, dsn string) *url.URL {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// An app role that owns the LeaseGate schema (or the database) could DROP SCHEMA ... CASCADE and destroy the
// audit chain without owning a table: migrate refuses it and doctor fails in production.
func TestSchemaOwnerAsAppRole(t *testing.T) {
	ownerDSN, appDSN, app := twoRoles(t)
	devEnv(t, ownerDSN, "http://127.0.0.1:1")
	if code, out := runCmd("migrate"); code != 0 {
		t.Fatalf("migrate: %q", out)
	}
	ctx := context.Background()
	su := mustURL(t, os.Getenv(pgtest.EnvDSN))
	su.Path = mustURL(t, ownerDSN).Path
	c, err := pgx.Connect(ctx, su.String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, "ALTER SCHEMA public OWNER TO "+app)
	_ = c.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEASEGATE_DATABASE_APP_ROLE", app)
	if code, out := runCmd("migrate"); code == 0 || !strings.Contains(out, "schema public") {
		t.Fatalf("migrate with schema owner as app role: %d %q", code, out)
	}
	prodEnv(t, appDSN)
	t.Setenv("LEASEGATE_DATABASE_ALLOW_OWNER_ROLE", "false")
	_, out := runCmd("doctor")
	for l := range strings.Lines(out) {
		if strings.Contains(l, "database-role") {
			if !strings.HasPrefix(l, "FAIL") || !strings.Contains(l, "schema public") {
				t.Fatalf("doctor: %s", l)
			}
			return
		}
	}
	t.Fatalf("no database-role line:\n%s", out)
}
