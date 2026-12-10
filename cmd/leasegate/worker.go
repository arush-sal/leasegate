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
	"strconv"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awseks "github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/arush-sal/leasegate/internal/channels/jira"
	"github.com/arush-sal/leasegate/internal/channels/slack"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/devfakes"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/notify/email"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/providers/mock"
	"github.com/arush-sal/leasegate/internal/scopes"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/policies"
)

// worker runs River jobs, the overdue detector and the outbox dispatcher,
// with metrics and health served only on Config.MetricsAddr.
func worker(args []string, _, stderr io.Writer) int {
	fl := flag.NewFlagSet("worker", flag.ContinueOnError)
	fl.SetOutput(stderr)
	if err := fl.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintf(stderr, "leasegate worker: %v\n", err)
		return 1
	}
	log := observability.NewLogger(stderr, cfg.LogLevel)
	slog.SetDefault(log) // nothing may log around the redacting logger
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	st, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Error("database", "error", err)
		return 1
	}
	defer st.Pool.Close()
	if s, err := jobs.Status(ctx, st.Pool); err != nil || !s.AtHead() {
		log.Error("schema not at head; run leasegate migrate", "status", s.String(), "error", err)
		return 1
	}
	g, err := guard.New(guard.DerivedParents{Store: postgres.NewGuardStore(db.New(st.Pool)), Derive: deriveParents},
		cfg.Guard.EvidenceTTL, nil)
	if err != nil {
		log.Error("guard", "error", err)
		return 1
	}
	reg := prometheus.NewRegistry()
	metrics := observability.NewMetrics(reg)
	observability.RegisterDBCollector(reg, st.Pool)
	observability.RegisterParentProtectedCollector(reg, st.Pool)
	if found, err := scopes.ParentProtected(ctx, db.New(st.Pool)); err != nil {
		log.Error("scopes parent-protect check", "error", err)
	} else {
		for _, f := range found {
			if !f.ByDesign {
				log.Warn("scope parent resource carries the protect tag: every grant in this scope is denied; pick a protect tag your IaC does not put on parent resources, or set protected_by_design",
					"scope", f.ScopeKey, "requestable", f.Requestable)
			}
		}
	}

	engine, err := policy.Load(ctx, policies.Bundle, cfg.Policy.EvalTimeout)
	if err != nil {
		log.Error("policy", "error", err)
		return 1
	}
	if policyDigest != "none" && engine.Digest() != policyDigest {
		log.Error("policy", "error", fmt.Sprintf("embedded policy digest %s != build digest %s", engine.Digest(), policyDigest))
		return 1
	}
	authz := jobs.PolicyAuthorizer{Store: st, Authz: &policy.Authorizer{Engine: engine, Guard: g, MaxRoleAge: cfg.Policy.MaxRoleAge}}
	var devFakes *devfakes.Fakes
	prov, err := providerRegistry(ctx, cfg, db.New(st.Pool))
	if err != nil {
		log.Error("providers", "error", err)
		return 1
	}
	if cfg.Providers.Mode == config.ProvidersFake {
		fakes, err := devfakes.Start()
		if err != nil {
			log.Error("dev fakes", "error", err)
			return 1
		}
		defer fakes.Close()
		fakes.Register(prov, db.New(st.Pool))
		devFakes = fakes
	}
	w := &jobs.Worker{Store: st, Providers: prov,
		Guard: g, Authorizer: authz, Metrics: metrics, Log: log,
		Options: jobs.Options{Grace: cfg.Jobs.Grace, ReconcileEvery: cfg.Jobs.ReconcileEvery, JobTimeout: cfg.Jobs.JobTimeout,
			RescueAfter: cfg.Jobs.RescueAfter, DiscardedRetention: cfg.Jobs.DiscardedRetention,
			VerifyTimeout: cfg.Jobs.VerifyTimeout, InviteTTL: cfg.Jobs.InviteTTL, MaxWorkers: cfg.Jobs.MaxWorkers, ApprovalReminderEvery: cfg.Approval.ReminderEvery}}
	d := &jobs.Dispatcher{Store: st, Lease: cfg.Outbox.Lease, MaxAttempts: cfg.Outbox.MaxAttempts, Log: log,
		PublicURL: cfg.PublicURL.String()}
	if m := cfg.Email; m.Enabled { // SMTP credentials stay in the worker
		d.Sinks = append(d.Sinks, &email.Sink{Addr: m.SMTPAddr, From: m.From, Username: m.Username, Password: m.Password, StartTLS: m.StartTLS})
	}
	if cfg.Slack.Enabled { // bot and API tokens stay in the worker
		d.Sinks = append(d.Sinks, slack.NewSink(cfg.Slack.Endpoint, cfg.Slack.BotToken))
	}
	if j := cfg.Jira; j.Enabled {
		d.Sinks = append(d.Sinks, jira.NewSink(j.BaseURL, j.APIUser, j.APIToken, j.StatusTracking))
	}

	mux := http.NewServeMux()
	if devFakes != nil {
		// Before readiness: make dev waits for the worker's /health/ready, then everything is requestable.
		if err := devFakes.Seed(ctx, st.Pool, w, cfg.OIDC.Issuer); err != nil {
			log.Error("dev fakes seed", "error", err)
			return 1
		}
		mux.Handle("POST /dev/capture/", devfakes.Capture(log)) // the dev Slack/Jira sinks' endpoint
		log.Warn("DEV ONLY: fake AWS IAM, EKS and GitHub providers (in memory) are active")
	}
	health := observability.NewHealth(map[string]observability.Check{
		"database":   st.Pool.Ping,
		"migrations": migrationsAtHead(st),
	})
	mux.Handle("GET /metrics", observability.MetricsHandler(reg))
	mux.Handle("GET /health/live", health.Live())
	mux.Handle("GET /health/ready", health.Ready())
	srv := &http.Server{Addr: cfg.MetricsAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.ListenAndServe() }()
	log.Info("leasegate worker started", "metrics_addr", cfg.MetricsAddr)

	runErr := make(chan error, 1)
	go func() { runErr <- jobs.Run(ctx, w, d, cfg.Jobs.OverdueEvery, cfg.Outbox.PollEvery) }()
	code := 0
	select {
	case err := <-srvErr:
		log.Error("metrics server", "error", err)
		stop()
		code = 1
		if err := <-runErr; err != nil {
			log.Error("worker", "error", err)
		}
	case err := <-runErr:
		if err != nil {
			log.Error("worker", "error", err)
			code = 1
		}
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("metrics shutdown", "error", err)
	}
	return code
}

// providerRegistry builds the enabled adapters. AWS credentials come from the
// SDK default chain (environment, web identity, instance role); LeaseGate never
// stores them. A custom endpoint is config-validated as dev + loopback only.
func providerRegistry(ctx context.Context, cfg config.Config, q *db.Queries) (providers.Registry, error) {
	reg := providers.Registry{}
	if cfg.Providers.Mode == config.ProvidersMock || cfg.Providers.Mode == config.ProvidersFake {
		reg[domain.ProviderMock] = mock.New(cfg.Providers.MockStatePath)
	}
	if a := cfg.Providers.AWS; a.Enabled {
		ac, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(a.Region))
		if err != nil {
			return nil, fmt.Errorf("aws config: %w", err)
		}
		client := iam.NewFromConfig(ac, func(o *iam.Options) {
			if a.Endpoint != "" {
				o.BaseEndpoint = aws.String(a.Endpoint)
			}
		})
		reg[domain.ProviderAWS] = awsiam.New(a.AccountID, client)
	}
	if k := cfg.Providers.EKS; k.Enabled {
		var p *eks.Provider
		for _, region := range k.Regions {
			ac, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
			if err != nil {
				return nil, fmt.Errorf("eks config %s: %w", region, err)
			}
			client := awseks.NewFromConfig(ac, func(o *awseks.Options) {
				if k.Endpoint != "" {
					o.BaseEndpoint = aws.String(k.Endpoint)
				}
			})
			if p == nil {
				p = eks.New(k.AccountID, region, client)
			} else {
				p.AddRegion(region, client)
			}
		}
		reg[domain.ProviderEKS] = p
	}
	if g := cfg.Providers.Github; g.Enabled {
		// The App key stays in this process; installation tokens are minted
		// per approved org only (approved scope external_id).
		appID, err := strconv.ParseInt(g.AppID, 10, 64)
		if err != nil {
			return nil, errors.New("github app id") // config-validated
		}
		key, err := github.ParsePrivateKey(g.PrivateKey)
		if err != nil {
			return nil, err
		}
		reg[domain.ProviderGitHub] = github.New(github.NewClient(appID, key, g.Endpoint, jobs.GitHubInstallation(q)))
	}
	return reg, nil
}

// migrationsAtHead is the readiness check that goose and River schemas are current.
func migrationsAtHead(st *postgres.Store) observability.Check {
	return func(ctx context.Context) error {
		s, err := jobs.Status(ctx, st.Pool)
		if err == nil && !s.AtHead() {
			err = errors.New(s.String())
		}
		return err
	}
}
