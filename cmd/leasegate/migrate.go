package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
)

// migrate applies the embedded goose migrations and River's own (`up`, the
// default), or prints the schema position (`status`). Both are idempotent. With
// LEASEGATE_DATABASE_APP_ROLE, `up` then grants that role least privilege.
func migrate(args []string, stdout, stderr io.Writer) int {
	sub := "up"
	switch {
	case len(args) > 1:
		fmt.Fprintln(stderr, "usage: leasegate migrate [up|status]")
		return 2
	case len(args) == 1:
		sub = args[0]
	}
	if sub != "up" && sub != "status" {
		fmt.Fprintln(stderr, "usage: leasegate migrate [up|status]")
		return 2
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintf(stderr, "leasegate migrate: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintf(stderr, "leasegate migrate: %v\n", err)
		return 1
	}
	defer st.Pool.Close()
	if sub == "up" {
		if err := jobs.Migrate(ctx, st.Pool); err != nil {
			fmt.Fprintf(stderr, "leasegate migrate: %v\n", err)
			return 1
		}
		if cfg.DatabaseAppRole != "" {
			if err := jobs.GrantAppRole(ctx, st.Pool, cfg.DatabaseAppRole); err != nil {
				fmt.Fprintf(stderr, "leasegate migrate: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "leasegate migrate: granted least privilege to %s\n", cfg.DatabaseAppRole)
		}
	}
	if sub == "up" {
		if err := applyScopesFile(ctx, cfg.ScopesFile, st.Pool, stdout); err != nil {
			fmt.Fprintf(stderr, "leasegate migrate: %v\n", err)
			return 1
		}
	}
	s, err := jobs.Status(ctx, st.Pool)
	if err != nil {
		fmt.Fprintf(stderr, "leasegate migrate: %v\n", err)
		return 1
	}
	head := "behind"
	if s.AtHead() {
		head = "at head"
	}
	fmt.Fprintf(stdout, "leasegate migrate: %s (%s)\n", s, head)
	return 0
}
