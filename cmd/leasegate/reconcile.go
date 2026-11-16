package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// reconcileCmd is the restore runbook's read-only pass: it reads provider state
// for every approved scope (recording drift for review) and reports the grants
// needing attention. It never writes to a provider, enqueues a job or moves a
// grant; the worker is the only write path. --read-only is required so a later
// write mode cannot be invoked by accident.
func reconcileCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	fl.SetOutput(stderr)
	ro := fl.Bool("read-only", false, "required: read provider state and report, no provider writes")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if !*ro {
		fmt.Fprintln(stderr, "leasegate reconcile: only --read-only is supported (the worker performs writes)")
		return 2
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintf(stderr, "leasegate reconcile: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintf(stderr, "leasegate reconcile: database: %v\n", err)
		return 1
	}
	defer st.Pool.Close()
	if s, err := jobs.Status(ctx, st.Pool); err != nil || !s.AtHead() {
		fmt.Fprintf(stderr, "leasegate reconcile: schema not at head (%s, %v); run leasegate migrate\n", s, err)
		return 1
	}
	prov, err := providerRegistry(ctx, cfg, db.New(st.Pool))
	if err != nil {
		fmt.Fprintf(stderr, "leasegate reconcile: providers: %v\n", err)
		return 1
	}
	// Every approved scope must have its adapter enabled here: ProviderDrift skips
	// uncovered scopes, and a restore must not pass on scopes it never inspected.
	scopes, err := db.New(st.Pool).ApprovedScopes(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "leasegate reconcile: scopes: %v\n", err)
		return 1
	}
	var skipped []string
	for _, s := range scopes {
		if prov[domain.ProviderKind(s.Provider)] == nil {
			skipped = append(skipped, s.Provider+"/"+s.ScopeKey)
		}
	}
	w := &jobs.Worker{Store: st, Providers: prov, Log: observability.NewLogger(stderr, cfg.LogLevel)}
	drift, err := w.ProviderDrift(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "leasegate reconcile: drift scan: %v\n", err)
		return 1
	}
	var active, expired, overdue, open int
	if err := st.Pool.QueryRow(ctx, `SELECT
	 (SELECT count(*) FROM grants WHERE state = 'ACTIVE' AND expires_at >= now()),
	 (SELECT count(*) FROM grants WHERE expires_at < now() AND state IN ('ACTIVE', 'EXPIRED', 'REVOKING', 'VERIFY_REVOKE', 'REVOKE_OVERDUE')),
	 (SELECT count(*) FROM grants WHERE state = 'REVOKE_OVERDUE'),
	 (SELECT count(*) FROM drift_events WHERE review_status = 'OPEN')`).Scan(&active, &expired, &overdue, &open); err != nil {
		fmt.Fprintf(stderr, "leasegate reconcile: report: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "read-only reconcile: scopes_scanned=%d scopes_skipped=%d new_drift=%d drift_open=%d active=%d expired_unrevoked=%d revoke_overdue=%d\n",
		len(scopes)-len(skipped), len(skipped), drift, open, active, expired, overdue)
	fmt.Fprintln(stdout, "no provider writes were made; review drift and overdue grants before starting the worker")
	if len(skipped) > 0 {
		fmt.Fprintf(stderr, "leasegate reconcile: FAIL approved scopes not inspected (enable their provider adapters): %s\n", strings.Join(skipped, ", "))
		return 1
	}
	return 0
}
