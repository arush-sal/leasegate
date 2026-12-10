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
	fmt.Fprintf(stdout, "leasegate migrate: scopes file sha256:%s: %d created, %d updated, %d unchanged\n", sum, r.Created, r.Updated, r.Unchanged)
	return nil
}
