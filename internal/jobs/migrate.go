package jobs

import (
	"context"
	"fmt"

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
