package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/scopes"
)

// applyScopesFile applies LEASEGATE_SCOPES_FILE (no-op when path is empty). It reads the env var directly,
// not via internal/config: the chart owns the reserved-env list that every config field must appear in.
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
	fmt.Fprintf(stdout, "leasegate migrate: scopes file sha256:%s: %d created, %d updated, %d unchanged\n", sum, r.Created, r.Updated, r.Unchanged)
	return nil
}
