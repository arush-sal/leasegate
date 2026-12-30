package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/scopes"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// doctor checks the deployment and exits 1 on any failure: configuration
// (which refuses production + mock), database, goose and River at head,
// policy bundle loads with the build digest, database role (production must not
// connect as a table owner), OIDC discovery, directory. Discovery status only
// warns: a fresh install has not run discovery yet.
func doctor(_ []string, stdout, _ io.Writer) int {
	failed := false
	report := func(name string, err error) {
		if err != nil {
			failed = true
			fmt.Fprintf(stdout, "FAIL %s: %v\n", name, err)
			return
		}
		fmt.Fprintf(stdout, "PASS %s\n", name)
	}
	cfg, err := config.Load(os.Getenv)
	report("config", err)
	if err != nil {
		return 1
	}
	if cfg.Env == config.EnvProduction && cfg.Providers.Mode != config.ProvidersNone { // config already refuses; belt and braces
		report("providers", errors.New("mock or fake providers in production"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	st, err := postgres.Open(ctx, cfg.DatabaseURL)
	report("database", err)
	if err == nil {
		defer st.Pool.Close()
		s, err := jobs.Status(ctx, st.Pool)
		if err == nil && !s.AtHead() {
			err = fmt.Errorf("%s; run leasegate migrate", s)
		}
		report("migrations", err)
		checkDatabaseRole(ctx, cfg, st, stdout, report)
		if err == nil {
			warns, err := checkParentProtected(ctx, st.Pool, cfg.Env == config.EnvProduction)
			for _, w := range warns {
				fmt.Fprintf(stdout, "WARN scopes: %s\n", w)
			}
			report("scopes", err)
			if roots, cerr := db.New(st.Pool).SelectionConflictRoots(ctx); cerr == nil && len(roots) > 0 {
				fmt.Fprintf(stdout, "WARN scopes: admin EXCLUDED selection blocks the scopes file's root_selection manageable on: %s (a human must resolve it)\n", strings.Join(roots, ", "))
			}
			warns, err = checkDiscovery(ctx, st.Pool)
			for _, w := range warns {
				fmt.Fprintf(stdout, "WARN discovery: %s\n", w)
			}
			if err != nil || len(warns) == 0 {
				report("discovery", err)
			}
		}
	}
	eng, err := loadPolicy(ctx, cfg)
	report("policy", err)
	if err == nil {
		fmt.Fprintf(stdout, "INFO policy: bundle %s effective %s\n", eng.BundleDigest(), eng.Digest())
		fails, warns := policyDataFindings(cfg, eng.Overlay())
		for _, w := range warns {
			fmt.Fprintf(stdout, "WARN policy-data: %s\n", w)
		}
		if len(fails) > 0 {
			report("policy-data", errors.New(strings.Join(fails, "; ")))
		} else if len(warns) == 0 {
			report("policy-data", nil)
		}
	}
	report("oidc", checkOIDC(ctx, cfg.OIDC.Issuer))
	report("directory", checkDirectory(cfg))
	if failed {
		return 1
	}
	return 0
}

// checkDatabaseRole fails production when the connected role can act as the owner of the database, the
// LeaseGate schema or any object in it: it could disable the append-only audit triggers or DROP SCHEMA ...
// CASCADE. Elsewhere it warns. A role that can CREATE in the schema or database is always a warning.
func checkDatabaseRole(ctx context.Context, cfg config.Config, st *postgres.Store, stdout io.Writer, report func(string, error)) {
	create, err := jobs.CreatePrivileges(ctx, st.Pool, "")
	if err != nil {
		report("database-role", err)
		return
	}
	owned, err := jobs.OwnerRisks(ctx, st.Pool, "")
	if err != nil {
		report("database-role", err)
		return
	}
	if len(owned) == 0 {
		if len(create) > 0 {
			fmt.Fprintf(stdout, "WARN database-role: the connected database role can CREATE in %s (directly, through a role or "+
				"through PUBLIC); run leasegate migrate as the schema owner with LEASEGATE_DATABASE_APP_ROLE=<role> to revoke it\n",
				strings.Join(create, ", "))
			return
		}
		report("database-role", nil)
		return
	}
	msg := jobs.OwnerError("the connected database role", owned) + ", so it could disable the append-only audit triggers or " +
		"drop the schema; connect api/worker as a DML-only role (create it, run leasegate migrate as the owner with " +
		"LEASEGATE_DATABASE_APP_ROLE=<role>, point LEASEGATE_DATABASE_URL at <role>) or set " +
		"LEASEGATE_DATABASE_ALLOW_OWNER_ROLE=true to accept the risk"
	if cfg.Env == config.EnvProduction && !cfg.DatabaseAllowOwnerRole {
		report("database-role", errors.New(msg))
		return
	}
	fmt.Fprintf(stdout, "WARN database-role: %s\n", msg)
}

func checkOIDC(ctx context.Context, issuer string) error {
	if issuer == "" {
		return errors.New("LEASEGATE_OIDC_ISSUER not set")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("discovery returned %s", resp.Status)
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return fmt.Errorf("discovery document: %w", err)
	}
	if doc.Issuer != issuer {
		return fmt.Errorf("discovery issuer %q != configured %q", doc.Issuer, issuer)
	}
	return nil
}

func checkDirectory(cfg config.Config) error {
	d := cfg.Directory
	switch d.Mode {
	case "google":
		if d.ServiceAccountFile == "" || d.AdminSubject == "" {
			return errors.New("google directory needs LEASEGATE_DIRECTORY_SERVICE_ACCOUNT_FILE and LEASEGATE_DIRECTORY_ADMIN_SUBJECT")
		}
		return readable(d.ServiceAccountFile)
	case "static":
		return readable(d.StaticFile)
	case "none":
		return nil // no directory: config validation already refuses any group rule
	}
	return fmt.Errorf("unknown directory mode %q", d.Mode)
}

func readable(path string) error {
	f, err := os.Open(path) //nolint:gosec // G304: operator-configured path
	if err != nil {
		return errors.New("file not readable") // the path may be sensitive; the variable name is in the caller's message
	}
	return f.Close()
}

// checkParentProtected reports eks scopes whose cluster carries the scope's
// protect tag (every grant would be denied). It fails, in production only,
// for a scope that is still requestable; every other finding is a warning.
func checkParentProtected(ctx context.Context, pool *pgxpool.Pool, production bool) (warns []string, err error) {
	found, err := scopes.ParentProtected(ctx, db.New(pool))
	if err != nil {
		return nil, err
	}
	var bad []string
	for _, f := range found {
		switch {
		case f.Fail() && production:
			bad = append(bad, f.ScopeKey)
		case f.Fail():
			warns = append(warns, f.ScopeKey+": the cluster carries the protect tag but its allowlist is requestable; every grant is denied")
		case f.Warn():
			warns = append(warns, f.ScopeKey+": the cluster carries the protect tag (set protected_by_design: true if intended)")
		}
	}
	if len(bad) > 0 {
		return warns, fmt.Errorf("requestable scopes whose cluster carries the protect tag, so every grant is denied (pick a protect tag your IaC does not put on parent resources): %s", strings.Join(bad, ", "))
	}
	return warns, nil
}

// checkDiscovery warns for approved scopes whose last discovery chunk failed and for those without a completed
// full discovery pass (their resources have no or stale evidence, so every grant on them fails closed).
func checkDiscovery(ctx context.Context, pool *pgxpool.Pool) (warns []string, err error) {
	rows, err := db.New(pool).ScopeDiscoveryStatus(ctx)
	if err != nil {
		return nil, err
	}
	var never []string
	for _, r := range rows {
		key := r.Provider + "/" + r.ScopeKey
		switch {
		case r.LastError != nil:
			at := ""
			if r.LastErrorAt != nil {
				at = " at " + r.LastErrorAt.UTC().Format(time.RFC3339)
			}
			warns = append(warns, fmt.Sprintf("%s: the last discovery chunk failed%s: %s", key, at, *r.LastError))
		case r.LastPassCompletedAt == nil:
			never = append(never, key+": never completed a full discovery pass (expected right after approval; grants in it fail closed until one does)")
		}
	}
	return append(warns, never...), nil
}
