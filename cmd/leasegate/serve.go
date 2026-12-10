package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/auth"
	"github.com/arush-sal/leasegate/internal/auth/oidc"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/devfakes"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/webui"
	"github.com/arush-sal/leasegate/policies"
)

// getenv is the configuration source (tests replace it).
var getenv = os.Getenv

// serve runs the public API + UI on HTTPAddr and metrics on MetricsAddr. It
// refuses to start on invalid config, an unreachable database or a policy
// bundle that fails to load or differs from the build digest (no fallback).
func serve(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("serve", flag.ContinueOnError)
	fl.SetOutput(stderr)
	addr := fl.String("addr", "", "listen address (default LEASEGATE_HTTP_ADDR)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintf(stderr, "leasegate serve: %v\n", err); return 1 }
	cfg, err := config.Load(getenv)
	if err != nil {
		return fail(err)
	}
	if cfg.Providers.Github.PrivateKey != "" {
		// Provider write credentials never reach the API process (spec 9.4 caveat).
		return fail(errors.New("LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY is worker-only: unset it for serve"))
	}
	if *addr != "" {
		cfg.HTTPAddr = *addr
	}
	log := observability.NewLogger(stderr, cfg.LogLevel)
	slog.SetDefault(log) // nothing may log around the redacting logger
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fail(err)
	}
	defer store.Pool.Close()
	engine, err := policy.Load(ctx, policies.Bundle, cfg.Policy.EvalTimeout)
	if err != nil {
		return fail(err)
	}
	if policyDigest != "none" && engine.Digest() != policyDigest {
		return fail(fmt.Errorf("embedded policy digest %s != build digest %s", engine.Digest(), policyDigest))
	}
	// IAM and EKS edges are requestable before they exist: their parents come from the key grammar.
	g, err := guard.New(guard.DerivedParents{Store: postgres.NewGuardStore(db.New(store.Pool)), Derive: deriveParents},
		cfg.Guard.EvidenceTTL, nil)
	if err != nil {
		return fail(err)
	}
	catalog, err := api.LoadCatalog(policies.Bundle)
	if err != nil {
		return fail(err)
	}
	if cfg.Providers.Mode == config.ProvidersFake {
		dev, err := api.LoadCatalog(devfakes.CatalogFS)
		if err != nil {
			return fail(err)
		}
		catalog = append(catalog, dev...)
	}
	ins, err := jobs.NewInsertClient(store.Pool)
	if err != nil {
		return fail(err)
	}
	sessions, authHandler, err := newSessions(ctx, cfg, store, log)
	if err != nil {
		return fail(err)
	}
	reg := prometheus.NewRegistry()
	metrics := observability.NewMetrics(reg)
	observability.RegisterDBCollector(reg, store.Pool)
	health := observability.NewHealth(map[string]observability.Check{
		"database":   func(ctx context.Context) error { return store.Pool.Ping(ctx) },
		"migrations": migrationsAtHead(store),
	})

	apiDeps := api.Deps{
		Store: store, Jobs: ins, Sessions: sessions, Logger: log, Metrics: metrics,
		Authz:   &policy.Authorizer{Engine: engine, Guard: g, MaxRoleAge: cfg.Policy.MaxRoleAge},
		Version: version, Commit: commit, UIMode: uiMode,
		DefaultDuration: cfg.Policy.DefaultRequestDuration, WritesPerMinute: cfg.RateLimit.WritesPerActorPerMinute,
		EvidenceTTL: cfg.Guard.EvidenceTTL, Catalog: catalog,
		PublicURL: strings.TrimRight(cfg.PublicURL.String(), "/"), ApprovalTimeout: cfg.Approval.Timeout,
		EmergencyMaxPerDay: cfg.Emergency.MaxPerDay, ProvidersMode: cfg.Providers.Mode, EnabledProviders: enabledProviders(cfg),
		AdminConfig: api.AdminConfig{PolicyDigest: engine.Digest(),
			ApprovalReminderSeconds: int64(cfg.Approval.ReminderEvery / time.Second),
			Channels: api.ChannelsState{Slack: cfg.Slack.Enabled, Jira: cfg.Jira.Enabled, Email: cfg.Email.Enabled,
				JiraStatusTracking: cfg.Jira.StatusTracking}},
	}
	if cfg.Slack.Enabled || cfg.Jira.Enabled {
		if cfg.Slack.BotToken != "" || cfg.Jira.APIToken != "" {
			return fail(errors.New("LEASEGATE_SLACK_BOT_TOKEN and LEASEGATE_JIRA_API_TOKEN are worker-only: unset them for serve"))
		}
		gv, err := auth.NewGroupVerifier(cfg)
		if err != nil {
			return fail(err)
		}
		apiDeps.Integrations = channels.NewHandler(channels.HandlerDeps{Config: cfg, Store: store, Metrics: metrics, Core: api.NewCore(apiDeps), Identities: channels.NewIdentities(db.New(store.Pool), cfg, gv)})
	}
	apiHandler := api.New(apiDeps)
	ui, _ := webui.FS()
	hc := httpserver.Config{Version: version, Commit: commit, UIMode: uiMode,
		UI: ui, API: apiHandler, Auth: authHandler, Ready: health.Ready(), Env: cfg.Env, ProvidersMode: cfg.Providers.Mode}
	if cfg.Env == config.EnvDev {
		hc.DevLanding = cfg.PublicURL.String() // headless dev: / points at the UI origin (make dev's Vite)
	}
	srv := httpserver.NewServer(cfg.HTTPAddr, httpserver.New(hc))
	msrv := httpserver.NewServer(cfg.MetricsAddr, observability.MetricsHandler(reg)) // never on the public mux

	errc := make(chan error, 2)
	go func() { errc <- srv.ListenAndServe() }()
	go func() { errc <- msrv.ListenAndServe() }()
	fmt.Fprintf(stdout, "leasegate serve: listening on %s (metrics %s) ui=%s policy=%s\n", cfg.HTTPAddr, cfg.MetricsAddr, uiMode, engine.Digest())
	code := 0
	select {
	case err := <-errc:
		fmt.Fprintf(stderr, "leasegate serve: %v\n", err)
		code = 1
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	for _, s := range []*http.Server{srv, msrv} {
		if err := s.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "leasegate serve: shutdown: %v\n", err)
			code = 1
		}
	}
	return code
}

// authConfig maps the process config to the OIDC client and login policy
// settings; LEASEGATE_OIDC_MODE=google switches both to direct Google login.
func authConfig(cfg config.Config) (oidc.Config, authpolicy.Config) {
	a, google := cfg.Auth, cfg.OIDC.Mode == config.OIDCModeGoogle
	oc := oidc.Config{Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.ClientID, ClientSecret: cfg.OIDC.ClientSecret, RedirectURL: cfg.OIDC.RedirectURL}
	if google {
		oc.Scopes = oidc.GoogleScopes
		if len(a.AllowedDomains) == 1 { // hd takes one domain; the hint is cosmetic, policy checks the claim
			oc.HostedDomainHint = a.AllowedDomains[0]
		}
	}
	return oc, authpolicy.Config{AllowedDomains: a.AllowedDomains, AllowedConnectors: a.AllowedConnectors, GoogleDirect: google, RequireHD: cfg.OIDC.RequireHostedDomain,
		AllowAnyDomainUser: a.AllowAnyDomainUser, AllowedUsers: a.AllowedUsers, AllowedGroups: a.AllowedGroups,
		AdminUsers: a.AdminUsers, AdminGroups: a.AdminGroups, ApproverUsers: a.ApproverUsers, ApproverGroups: a.ApproverGroups,
		AuditorUsers: a.AuditorUsers, AuditorGroups: a.AuditorGroups, SelfApproveUsers: a.SelfApproveUsers,
		CacheTTL: a.GroupCacheTTL, StaleGrace: a.GroupStaleGrace}
}

// newSessions builds the session layer (W2's session.Manager) and its /auth
// routes. OIDC discovery and the group directory must be reachable and valid
// at startup; there is no fallback.
func newSessions(ctx context.Context, cfg config.Config, store *postgres.Store, log *slog.Logger) (api.Sessions, http.Handler, error) {
	occ, pcc := authConfig(cfg)
	oc, err := oidc.New(ctx, occ)
	if err != nil {
		return nil, nil, err
	}
	gv, err := auth.NewGroupVerifier(cfg)
	if err != nil {
		return nil, nil, err
	}
	pol := authpolicy.New(pcc, gv)
	m := session.NewManager(store, oc, pol, cfg.Session, cfg.PublicURL, nil, log)
	mux := http.NewServeMux()
	m.Routes(mux)
	return m, mux, nil
}

// enabledProviders lists what the request chooser may offer: mock only in mock/fake mode, the
// real providers when enabled (fake mode stands in for all of them).
func enabledProviders(cfg config.Config) []string {
	fake := cfg.Providers.Mode == config.ProvidersFake
	out := []string{}
	for _, p := range []struct {
		name string
		on   bool
	}{
		{"mock", cfg.Providers.Mode == config.ProvidersMock || fake},
		{"aws", cfg.Providers.AWS.Enabled || fake},
		{"eks", cfg.Providers.EKS.Enabled || fake},
		{"github", cfg.Providers.Github.Enabled || fake},
	} {
		if p.on {
			out = append(out, p.name)
		}
	}
	return out
}
