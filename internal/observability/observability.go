// Package observability is LeaseGate's logging, metrics and health API
// (spec 13.2). F contract; W4 owns the full implementation (nested and URL
// redaction, DB collector).
package observability

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	redactContains = []string{"token", "secret", "password", "cookie", "authorization"}
	redactExact    = []string{"code", "state", "nonce", "verifier", "database_url"}
)

// NewLogger returns a JSON logger that redacts sensitive top-level keys.
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			k := strings.ToLower(a.Key)
			if slices.Contains(redactExact, k) || slices.ContainsFunc(redactContains, func(s string) bool { return strings.Contains(k, s) }) {
				return slog.String(a.Key, "[REDACTED]")
			}
			return a
		}}))
}

// Metrics are the spec 13.2 application metrics ("leasegate_" prefix).
type Metrics struct {
	OPADecisionErrors, OPADenials, TerraformBlocks, OwnershipUnknownBlocks, ProviderWriteErrors, WebhookReplayRejected prometheus.Counter
	ApprovalsWaitingSeconds, ProvisioningSeconds, GrantActivationLagSeconds, RevocationLatencySeconds                  prometheus.Histogram
}

// NewMetrics creates and registers the metrics on reg (panics on duplicate registration).
func NewMetrics(reg prometheus.Registerer) *Metrics {
	c := func(name, help string) prometheus.Counter {
		return prometheus.NewCounter(prometheus.CounterOpts{Name: "leasegate_" + name, Help: help})
	}
	h := func(name, help string) prometheus.Histogram {
		return prometheus.NewHistogram(prometheus.HistogramOpts{Name: "leasegate_" + name, Help: help,
			Buckets: prometheus.ExponentialBuckets(1, 2, 14)})
	}
	m := &Metrics{
		OPADecisionErrors:         c("opa_decision_errors", "OPA evaluations that failed closed."),
		OPADenials:                c("opa_denials", "OPA deny decisions."),
		TerraformBlocks:           c("terraform_blocks", "Mutations blocked as protected."),
		OwnershipUnknownBlocks:    c("ownership_unknown_blocks", "Mutations blocked for unknown or stale ownership."),
		ProviderWriteErrors:       c("provider_write_errors", "Provider write errors."),
		WebhookReplayRejected:     c("webhook_replay_rejected", "Rejected webhook replays."),
		ApprovalsWaitingSeconds:   h("approvals_waiting_seconds", "Time requests wait for approval."),
		ProvisioningSeconds:       h("provisioning_seconds", "Time from approval to verified grant."),
		GrantActivationLagSeconds: h("grant_activation_lag_seconds", "Lag between provider write and verified activation."),
		RevocationLatencySeconds:  h("revocation_latency_seconds", "Time from expiry to verified revocation."),
	}
	reg.MustRegister(m.OPADecisionErrors, m.OPADenials, m.TerraformBlocks, m.OwnershipUnknownBlocks, m.ProviderWriteErrors,
		m.WebhookReplayRejected, m.ApprovalsWaitingSeconds, m.ProvisioningSeconds, m.GrantActivationLagSeconds,
		m.RevocationLatencySeconds)
	return m
}

// RegisterDBCollector registers the SQL-backed gauges (requests_pending,
// grants_active, grants_expired_unrevoked, revocation_overdue,
// jobs_deadlettered, drift_events, orphaned_temporary_resources). Stub: W4.
func RegisterDBCollector(_ prometheus.Registerer, _ *pgxpool.Pool) {}

// Check is one readiness probe.
type Check func(ctx context.Context) error

// Health serves liveness and readiness.
type Health struct{ checks map[string]Check }

// NewHealth returns a Health running checks on Ready.
func NewHealth(checks map[string]Check) *Health { return &Health{checks: checks} }

// Live always reports 200 while the process serves HTTP.
func (h *Health) Live() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
}

// Ready reports 200 only when there is at least one check and all pass.
func (h *Health) Ready() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := http.StatusOK
		if len(h.checks) == 0 {
			code = http.StatusServiceUnavailable
		}
		for _, c := range h.checks {
			if c(r.Context()) != nil {
				code = http.StatusServiceUnavailable
			}
		}
		w.WriteHeader(code)
	})
}

// MetricsHandler serves g. Mount it ONLY on Config.MetricsAddr, never the public mux.
func MetricsHandler(g prometheus.Gatherer) http.Handler {
	return promhttp.HandlerFor(g, promhttp.HandlerOpts{})
}
