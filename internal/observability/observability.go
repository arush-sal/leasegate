// Package observability is LeaseGate's logging, metrics and health API
// (spec 13.2): a redacting JSON logger, the leasegate_* metrics, a SQL-backed
// gauge collector and readiness checks.
package observability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

const redacted = "[REDACTED]"

var (
	redactContains = []string{"token", "secret", "password", "cookie", "authorization", "verifier", "nonce"}
	redactExact    = []string{"code", "state", "database_url"}
	// ?a=b&c=d style pairs inside any logged string (URLs, wrapped errors) and user:password@ userinfo.
	queryPair = regexp.MustCompile(`([?&;])([^=&#\s"']+)=([^&#\s"']*)`)
	userinfo  = regexp.MustCompile(`(://[^/\s:@]+:)[^@/\s]+@`)
)

func sensitive(key string) bool {
	k := strings.ToLower(key)
	return slices.Contains(redactExact, k) || slices.ContainsFunc(redactContains, func(s string) bool { return strings.Contains(k, s) })
}

func scrubString(s string) string {
	s = userinfo.ReplaceAllString(s, "${1}"+redacted+"@")
	return queryPair.ReplaceAllStringFunc(s, func(m string) string {
		p := queryPair.FindStringSubmatch(m)
		if sensitive(p[2]) {
			return p[1] + p[2] + "=" + redacted
		}
		return m
	})
}

// scrub redacts sensitive map keys and URL secrets inside any logged value.
func scrub(v any) any {
	switch x := v.(type) {
	case string:
		return scrubString(x)
	case error:
		return scrubString(x.Error())
	case []string:
		return slices.Collect(func(yield func(string) bool) {
			for _, e := range x {
				if !yield(scrubString(e)) {
					return
				}
			}
		})
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = scrub(e)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, e := range x {
			if sensitive(k) {
				e = redacted
			}
			out[k] = scrubString(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			if sensitive(k) {
				out[k] = redacted
			} else {
				out[k] = scrub(e)
			}
		}
		return out
	case fmt.Stringer: // *url.URL, uuid.UUID, ...
		return scrubString(x.String())
	case url.URL:
		return scrubString(x.String())
	}
	// Fail closed for everything else (http.Header, structs, typed maps): scrub its JSON form.
	b, err := json.Marshal(v)
	if err != nil {
		return redacted
	}
	var t any
	if err := json.Unmarshal(b, &t); err != nil {
		return redacted
	}
	switch t.(type) {
	case string, []any, map[string]any:
		return scrub(t)
	}
	return v
}

// NewLogger returns a JSON logger that redacts sensitive keys at any group depth,
// sensitive group names, secrets in URL query strings and userinfo, and sensitive keys in map values.
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if sensitive(a.Key) || slices.ContainsFunc(groups, sensitive) {
				return slog.String(a.Key, redacted)
			}
			switch a.Value.Kind() {
			case slog.KindString:
				return slog.String(a.Key, scrubString(a.Value.String()))
			case slog.KindAny:
				return slog.Any(a.Key, scrub(a.Value.Any()))
			}
			return a
		}}))
}

// Metrics are the spec 13.2 application metrics ("leasegate_" prefix).
type Metrics struct {
	OPADecisionErrors, OPADenials, TerraformBlocks, OwnershipUnknownBlocks, ProviderWriteErrors, WebhookReplayRejected prometheus.Counter
	ApprovalsWaitingSeconds, ProvisioningSeconds, GrantActivationLagSeconds, RevocationLatencySeconds                  prometheus.Histogram
	// ReconcileScopesSkipped is set by the worker's drift scan (0 on the api): approved scopes it could not inspect.
	ReconcileScopesSkipped prometheus.Gauge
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
		ReconcileScopesSkipped: prometheus.NewGauge(prometheus.GaugeOpts{Name: "leasegate_reconcile_scopes_skipped",
			Help: "Approved scopes the last drift scan could not inspect (no enabled provider adapter)."}),
	}
	reg.MustRegister(m.OPADecisionErrors, m.OPADenials, m.TerraformBlocks, m.OwnershipUnknownBlocks, m.ProviderWriteErrors,
		m.WebhookReplayRejected, m.ApprovalsWaitingSeconds, m.ProvisioningSeconds, m.GrantActivationLagSeconds,
		m.RevocationLatencySeconds, m.ReconcileScopesSkipped)
	return m
}

type dbCollector struct {
	pool  *pgxpool.Pool
	descs [9]*prometheus.Desc
}

// Names, in query column order.
var gaugeNames = [9]string{"requests_pending", "grants_active", "grants_expired_unrevoked", "revocation_overdue",
	"jobs_deadlettered", "drift_events", "orphaned_temporary_resources", "outbox_pending", "notifications_failed"}

const gaugeSQL = `SELECT
 (SELECT count(*) FROM requests WHERE status = 'PENDING_APPROVAL'),
 (SELECT count(*) FROM grants WHERE state = 'ACTIVE'),
 (SELECT count(*) FROM grants WHERE expires_at < now() AND state IN ('ACTIVE', 'EXPIRED', 'REVOKING', 'VERIFY_REVOKE', 'REVOKE_OVERDUE')),
 (SELECT count(*) FROM grants WHERE state = 'REVOKE_OVERDUE'),
 (SELECT count(*) FROM job_dead_letters WHERE acknowledged_at IS NULL),
 (SELECT count(*) FROM drift_events WHERE review_status = 'OPEN'),
 (SELECT count(*) FROM provider_assignments pa WHERE pa.broker_created AND pa.state <> 'REMOVED_VERIFIED'
    AND NOT EXISTS (SELECT 1 FROM grant_assignment_refs r WHERE r.assignment_id = pa.id AND r.state = 'ACTIVE')),
 (SELECT count(*) FROM outbox WHERE state = 'PENDING'),
 (SELECT count(*) FROM notification_deliveries WHERE state = 'FAILED')`

func (c *dbCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range c.descs {
		ch <- d
	}
}

// Collect queries on every scrape. A failed query yields an invalid metric so the scrape errors
// instead of reporting misleading zeros.
func (c *dbCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var v [9]int64
	if err := c.pool.QueryRow(ctx, gaugeSQL).Scan(&v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8]); err != nil {
		for _, d := range c.descs {
			ch <- prometheus.NewInvalidMetric(d, err)
		}
		return
	}
	for i, d := range c.descs {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, float64(v[i]))
	}
}

// RegisterDBCollector registers the SQL-backed gauges (requests_pending,
// grants_active, grants_expired_unrevoked, revocation_overdue,
// jobs_deadlettered, drift_events, orphaned_temporary_resources, outbox_pending,
// notifications_failed), evaluated per scrape.
func RegisterDBCollector(reg prometheus.Registerer, pool *pgxpool.Pool) {
	c := &dbCollector{pool: pool}
	for i, n := range gaugeNames {
		c.descs[i] = prometheus.NewDesc("leasegate_"+n, "Current "+strings.ReplaceAll(n, "_", " ")+" (SQL, per scrape).", nil, nil)
	}
	reg.MustRegister(c)
}

// Check is one readiness probe.
type Check func(ctx context.Context) error

// Health serves liveness and readiness.
type Health struct{ checks map[string]Check }

// NewHealth returns a Health running checks on Ready.
func NewHealth(checks map[string]Check) *Health { return &Health{checks: checks} }

// Live always reports 200 while the process serves HTTP.
func (h *Health) Live() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
	})
}

// Ready reports 200 only when there is at least one check and all pass. A failing
// response names the failed checks, never their errors.
func (h *Health) Ready() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var failed []string
		for n, c := range h.checks {
			if c(ctx) != nil {
				failed = append(failed, n)
			}
		}
		sort.Strings(failed)
		w.Header().Set("Content-Type", "application/json")
		if len(h.checks) == 0 || len(failed) > 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprintf(w, `{"status":"unavailable","failed":%s}`+"\n", strconv.Quote(strings.Join(failed, ",")))
			return
		}
		_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
	})
}

// DBCheck fails when PostgreSQL does not answer.
func DBCheck(pool *pgxpool.Pool) Check {
	return func(ctx context.Context) error { return pool.Ping(ctx) }
}

// PolicyCheck fails until the OPA bundle is loaded and verified.
func PolicyCheck(loaded func() bool) Check {
	return func(context.Context) error {
		if !loaded() {
			return errors.New("policy bundle not loaded")
		}
		return nil
	}
}

// MigrationsCheck fails while the applied goose version is below latest (or goose has never run).
func MigrationsCheck(pool *pgxpool.Pool, latest int64) Check {
	return func(ctx context.Context) error {
		var applied int64
		if err := pool.QueryRow(ctx, `SELECT coalesce(max(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&applied); err != nil {
			return fmt.Errorf("migration state unreadable: %w", err)
		}
		if applied < latest {
			return fmt.Errorf("migrations behind: applied %d, want %d", applied, latest)
		}
		return nil
	}
}

var migrationFile = regexp.MustCompile(`^(\d+)_.*\.sql$`)

// LatestMigration returns the highest NNNNN_name.sql version in fsys.
func LatestMigration(fsys fs.FS) (int64, error) {
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		return 0, err
	}
	var latest int64
	for _, n := range names {
		if m := migrationFile.FindStringSubmatch(n); m != nil {
			v, _ := strconv.ParseInt(m[1], 10, 64)
			latest = max(latest, v)
		}
	}
	if latest == 0 {
		return 0, errors.New("no migrations found")
	}
	return latest, nil
}

// MetricsHandler serves g. Mount it ONLY on Config.MetricsAddr, never the public mux.
func MetricsHandler(g prometheus.Gatherer) http.Handler {
	return promhttp.HandlerFor(g, promhttp.HandlerOpts{})
}

// NewMetricsServer is the dedicated metrics listener: GET /metrics only, everything else 404.
func NewMetricsServer(addr string, g prometheus.Gatherer) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", MetricsHandler(g))
	return &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
}

type parentCollector struct {
	pool *pgxpool.Pool
	desc *prometheus.Desc
}

func (c *parentCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

// Collect emits one series per registered cluster scope (the label is bounded by registered scopes):
// 1 when the cluster carries the scope's protect tag (every grant is denied), else 0; 0 when the
// scope is protected_by_design.
func (c *parentCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := db.New(c.pool).EKSScopeParentProtection(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(c.desc, err)
		return
	}
	for _, r := range rows {
		v := 0.0
		if r.ParentProtected && !r.ProtectedByDesign {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, v, r.ScopeKey)
	}
}

// RegisterParentProtectedCollector registers leasegate_scope_parent_protected{scope}, evaluated per scrape.
func RegisterParentProtectedCollector(reg prometheus.Registerer, pool *pgxpool.Pool) {
	reg.MustRegister(&parentCollector{pool: pool, desc: prometheus.NewDesc("leasegate_scope_parent_protected",
		"1 when a registered scope's parent resource carries the scope's protect tag, so every grant in it is denied (SQL, per scrape).",
		[]string{"scope"}, nil)})
}

type discoveryCollector struct {
	pool             *pgxpool.Pool
	success, failing *prometheus.Desc
}

func (c *discoveryCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.success; ch <- c.failing }

// Collect emits, per approved scope (labels bounded by registered scopes), the end of its last full discovery
// pass (0: none yet) and whether its last discovery chunk failed.
func (c *discoveryCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := db.New(c.pool).ScopeDiscoveryStatus(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(c.success, err)
		return
	}
	for _, r := range rows {
		success, failing := 0.0, 0.0
		if r.LastPassCompletedAt != nil {
			success = float64(r.LastPassCompletedAt.Unix())
		}
		if r.LastError != nil {
			failing = 1
		}
		ch <- prometheus.MustNewConstMetric(c.success, prometheus.GaugeValue, success, r.Provider, r.ScopeKey)
		ch <- prometheus.MustNewConstMetric(c.failing, prometheus.GaugeValue, failing, r.Provider, r.ScopeKey)
	}
}

// RegisterDiscoveryCollector registers leasegate_scope_discovery_last_success_timestamp_seconds{provider,scope}
// and leasegate_scope_discovery_failing{provider,scope}, evaluated per scrape.
func RegisterDiscoveryCollector(reg prometheus.Registerer, pool *pgxpool.Pool) {
	labels := []string{"provider", "scope"}
	reg.MustRegister(&discoveryCollector{pool: pool,
		success: prometheus.NewDesc("leasegate_scope_discovery_last_success_timestamp_seconds",
			"Unix time an approved scope's last full discovery pass completed; 0 when it has none yet (SQL, per scrape).", labels, nil),
		failing: prometheus.NewDesc("leasegate_scope_discovery_failing",
			"1 when an approved scope's last discovery chunk failed (SQL, per scrape).", labels, nil)})
}
