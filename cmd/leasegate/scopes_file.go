package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/scopes"
)

// applyScopesFile applies LEASEGATE_SCOPES_FILE (no-op when path is empty).
func applyScopesFile(ctx context.Context, path string, pool *pgxpool.Pool, stdout io.Writer) error {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path (LEASEGATE_SCOPES_FILE)
	if err != nil {
		return err
	}
	specs, sum, err := scopes.Parse(raw)
	if err != nil {
		return err
	}
	r, err := scopes.ApplyFile(ctx, pool, specs, sum, time.Now().UTC())
	if err != nil {
		return err
	}
	for _, k := range r.Skipped {
		slog.Warn("scopes file: github org not discovered yet; skipped, it is applied on the next migrate run after discovery", "scope", k)
	}
	for _, k := range r.SelectionsPending {
		slog.Warn("scopes file: root_selection pending: resource not discovered yet; it is applied on the next migrate run after discovery", "resource", k)
	}
	for _, k := range r.SelectionConflicts {
		slog.Warn("scopes file: root_selection manageable not applied: an admin EXCLUDED selection is kept (config may tighten, never loosen); a human must resolve it", "resource", k)
	}
	fmt.Fprintf(stdout, "leasegate migrate: scopes file sha256:%s: %d created, %d updated, %d unchanged, %d root selections applied, %d pending\n", sum, r.Created, r.Updated, r.Unchanged, r.SelectionsApplied, len(r.SelectionsPending))
	return nil
}
