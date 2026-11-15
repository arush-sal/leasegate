// Package migrations embeds LeaseGate's goose SQL migrations (ADR-0008).
// River's own schema is applied separately with rivermigrate.
package migrations

import (
	"database/sql"
	"embed"

	"github.com/pressly/goose/v3"
)

// FS holds every NNNNN_name.sql migration.
//
//go:embed *.sql
var FS embed.FS

// NewProvider returns a goose provider for db (a pgx stdlib *sql.DB).
func NewProvider(db *sql.DB) (*goose.Provider, error) {
	return goose.NewProvider(goose.DialectPostgres, db, FS)
}
