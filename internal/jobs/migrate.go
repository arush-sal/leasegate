package jobs

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"

	"github.com/arush-sal/leasegate/migrations"
)

// MigrationStatus is the schema position of a database.
type MigrationStatus struct {
	GooseCurrent, GooseTarget int64
	RiverCurrent, RiverTarget int
}

// AtHead reports whether both goose and River are fully migrated.
func (s MigrationStatus) AtHead() bool {
	return s.GooseCurrent == s.GooseTarget && s.RiverCurrent == s.RiverTarget
}

func (s MigrationStatus) String() string {
	return fmt.Sprintf("goose %d/%d river %d/%d", s.GooseCurrent, s.GooseTarget, s.RiverCurrent, s.RiverTarget)
}

// Migrate applies every goose migration, then River's (idempotent).
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }() // closes the wrapper only, not the pool
	p, err := migrations.NewProvider(sqlDB)
	if err != nil {
		return err
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("goose up: %w", err)
	}
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		return err
	}
	if _, err := m.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("river migrate up: %w", err)
	}
	return nil
}

// Status reads the goose and River schema positions without writing. A database River never
// touched reports RiverCurrent 0.
func Status(ctx context.Context, pool *pgxpool.Pool) (MigrationStatus, error) {
	var s MigrationStatus
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	p, err := migrations.NewProvider(sqlDB)
	if err != nil {
		return s, err
	}
	// Strictly read-only: goose's GetVersions creates a missing version table,
	// which would make an empty restore target nonempty. Report 0 instead.
	var gooseTable bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('goose_db_version') IS NOT NULL`).Scan(&gooseTable); err != nil {
		return s, err
	}
	if gooseTable {
		if s.GooseCurrent, s.GooseTarget, err = p.GetVersions(ctx); err != nil {
			return s, fmt.Errorf("goose status: %w", err)
		}
	} else if src := p.ListSources(); len(src) > 0 {
		s.GooseTarget = src[len(src)-1].Version
	}
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		return s, err
	}
	all := m.AllVersions()
	s.RiverTarget = all[len(all)-1].Version
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('river_migration') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return s, err
	}
	have, err := m.ExistingVersions(ctx)
	if err != nil {
		return s, fmt.Errorf("river status: %w", err)
	}
	if len(have) > 0 {
		s.RiverCurrent = have[len(have)-1].Version
	}
	return s, nil
}

// querier is satisfied by *pgxpool.Pool and pgx.Tx.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func column(ctx context.Context, q querier, sql string, args ...any) ([]string, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// AppendOnlyTables lists, sorted, the tables of the current schema whose rows a reject_mutation
// trigger protects (audit chain, policy decisions). Derived from the catalog so a new append-only
// migration is covered without a second list to keep in sync.
func AppendOnlyTables(ctx context.Context, q querier) ([]string, error) {
	return column(ctx, q, `SELECT DISTINCT c.relname::text FROM pg_trigger t
		JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid
		WHERE NOT t.tgisinternal AND p.proname = 'reject_mutation' AND c.relnamespace = current_schema()::regnamespace
		ORDER BY 1`)
}

// OwnerTables lists the tables of the current schema that role (current_user when "") owns or can
// act as the owner of (owner, member of the owner, superuser): such a role can ALTER TABLE ...
// DISABLE TRIGGER and rewrite the append-only tables.
func OwnerTables(ctx context.Context, q querier, role string) ([]string, error) {
	return column(ctx, q, `SELECT c.relname::text FROM pg_class c
		WHERE c.relkind IN ('r', 'p') AND c.relnamespace = current_schema()::regnamespace
		AND pg_has_role(coalesce(nullif($1, ''), current_user), c.relowner, 'MEMBER') ORDER BY 1`, role)
}

// readOnlyTables are migration bookkeeping the application reads (doctor, River) but never writes.
var readOnlyTables = []string{"goose_db_version", "river_migration"}

// GrantAppRole gives role least privilege on the current schema, in one transaction, idempotently:
// DML on every table, SELECT+INSERT on append-only tables, SELECT on migration bookkeeping,
// sequences and functions as needed, and default privileges for tables the migrating role creates
// later. Anything broader granted earlier is revoked first. role must not be able to act as owner.
func GrantAppRole(ctx context.Context, pool *pgxpool.Pool, role string) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if owned, err := OwnerTables(ctx, tx, role); err != nil {
			return err
		} else if len(owned) > 0 {
			return fmt.Errorf("app role %q owns or can act as the owner of %d tables (e.g. %s): use a separate role without "+
				"ownership, membership in the owner role or superuser (REASSIGN OWNED BY %[1]s TO <owner>)", role, len(owned), owned[0])
		}
		appendOnly, err := AppendOnlyTables(ctx, tx)
		if err != nil {
			return err
		}
		var schema string
		var version int
		if err := tx.QueryRow(ctx, `SELECT current_schema(), current_setting('server_version_num')::int`).Scan(&schema, &version); err != nil {
			return err
		}
		r, s := pgx.Identifier{role}.Sanitize(), pgx.Identifier{schema}.Sanitize()
		stmts := []string{
			"REVOKE ALL ON SCHEMA " + s + " FROM " + r,
			"GRANT USAGE ON SCHEMA " + s + " TO " + r,
			"REVOKE ALL ON ALL TABLES IN SCHEMA " + s + " FROM " + r,
			"REVOKE ALL ON ALL SEQUENCES IN SCHEMA " + s + " FROM " + r,
			"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + s + " TO " + r,
			"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA " + s + " TO " + r,
			"GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA " + s + " TO " + r,
			"ALTER DEFAULT PRIVILEGES IN SCHEMA " + s + " GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO " + r,
			"ALTER DEFAULT PRIVILEGES IN SCHEMA " + s + " GRANT USAGE, SELECT ON SEQUENCES TO " + r,
		}
		for _, t := range appendOnly {
			stmts = append(stmts, "REVOKE UPDATE, DELETE ON "+pgx.Identifier{schema, t}.Sanitize()+" FROM "+r)
		}
		for _, t := range readOnlyTables {
			stmts = append(stmts, "REVOKE INSERT, UPDATE, DELETE ON "+pgx.Identifier{schema, t}.Sanitize()+" FROM "+r)
		}
		if version >= 170000 { // River's reindexer runs REINDEX INDEX CONCURRENTLY on river_job (MAINTAIN is PG17+)
			stmts = append(stmts, "GRANT MAINTAIN ON "+pgx.Identifier{schema, "river_job"}.Sanitize()+" TO "+r)
		}
		for _, q := range stmts {
			if _, err := tx.Exec(ctx, q); err != nil {
				return fmt.Errorf("grant app role: %s: %w", q, err)
			}
		}
		// GRANT by a non-owner only warns: verify it took.
		missing, err := column(ctx, tx, `SELECT c.relname::text FROM pg_class c WHERE c.relkind IN ('r', 'p')
			AND c.relnamespace = current_schema()::regnamespace AND NOT has_table_privilege($1, c.oid, 'SELECT') ORDER BY 1`, role)
		if err != nil {
			return err
		}
		if len(missing) > 0 {
			return fmt.Errorf("grant app role: %q still lacks SELECT on %v: run leasegate migrate as the owner of every LeaseGate table", role, missing)
		}
		return nil
	})
}
