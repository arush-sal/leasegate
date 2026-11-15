package observability_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/observability"
)

func TestLoggerJSONRedacts(t *testing.T) {
	var b bytes.Buffer
	observability.NewLogger(&b, slog.LevelInfo).Info("login", "token", "t0k3n", "Client_Secret", "s", "state", "st8", "user", "alice", "grant_state", "ACTIVE")
	out := b.String()
	if !strings.HasPrefix(out, "{") || strings.Contains(out, "t0k3n") || strings.Contains(out, `"s"`) || strings.Contains(out, "st8") || !strings.Contains(out, "alice") || !strings.Contains(out, "ACTIVE") {
		t.Errorf("log line %s", out)
	}
}

func TestMetricsRegistered(t *testing.T) {
	reg := prometheus.NewPedanticRegistry()
	m := observability.NewMetrics(reg)
	m.OPADenials.Inc()
	m.ProvisioningSeconds.Observe(1)
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(fams) != 10 {
		t.Errorf("%d metric families, want 10", len(fams))
	}
	for _, f := range fams {
		if !strings.HasPrefix(f.GetName(), "leasegate_") {
			t.Errorf("metric %s lacks leasegate_ prefix", f.GetName())
		}
	}
	rec := httptest.NewRecorder()
	observability.MetricsHandler(reg).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "leasegate_opa_denials 1") {
		t.Errorf("metrics %d %s", rec.Code, rec.Body.String())
	}
}

func TestHealth(t *testing.T) {
	get := func(h http.Handler) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		return rec.Code
	}
	ok := func(context.Context) error { return nil }
	bad := func(context.Context) error { return errors.New("db down") }
	if c := get(observability.NewHealth(nil).Live()); c != http.StatusOK {
		t.Errorf("live %d", c)
	}
	if c := get(observability.NewHealth(nil).Ready()); c != http.StatusServiceUnavailable {
		t.Errorf("ready without checks %d, want 503 (fail closed)", c)
	}
	if c := get(observability.NewHealth(map[string]observability.Check{"db": ok, "policy": bad}).Ready()); c != http.StatusServiceUnavailable {
		t.Errorf("ready with failing check %d", c)
	}
	if c := get(observability.NewHealth(map[string]observability.Check{"db": ok}).Ready()); c != http.StatusOK {
		t.Errorf("ready %d", c)
	}
	// Same body as httpserver's default probes, so wiring Health in changes nothing for clients.
	for _, h := range []http.Handler{observability.NewHealth(nil).Live(), observability.NewHealth(map[string]observability.Check{"db": ok}).Ready()} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Body.String() != "{\"status\":\"ok\"}\n" {
			t.Errorf("probe body %q", rec.Body.String())
		}
	}
}

func logLine(t *testing.T, f func(l *slog.Logger)) string {
	t.Helper()
	var b bytes.Buffer
	f(observability.NewLogger(&b, slog.LevelInfo))
	return b.String()
}

func TestRedactionAllKeys(t *testing.T) {
	for _, k := range []string{"token", "access_token", "secret", "client_secret", "password", "cookie", "Set-Cookie",
		"authorization", "code", "state", "nonce", "verifier", "code_verifier", "database_url", "DATABASE_URL"} {
		out := logLine(t, func(l *slog.Logger) { l.Info("m", k, "LEAK-"+k) })
		if strings.Contains(out, "LEAK") || !strings.Contains(out, "[REDACTED]") {
			t.Errorf("key %q not redacted: %s", k, out)
		}
	}
	// Non-sensitive substrings stay readable.
	out := logLine(t, func(l *slog.Logger) { l.Info("m", "decode_error", "visible", "statement", "visible2") })
	if !strings.Contains(out, "visible") || !strings.Contains(out, "visible2") {
		t.Errorf("over-redaction: %s", out)
	}
}

func TestRedactionNestedGroups(t *testing.T) {
	out := logLine(t, func(l *slog.Logger) {
		l.Info("m", slog.Group("session", slog.String("id", "sid-ok"), slog.Group("oidc", slog.String("client_secret", "LEAK1"), slog.String("state", "LEAK2"))))
		l.WithGroup("auth").Info("m", "password", "LEAK3", "groups", "group:a@example.com")
		l.With(slog.Group("req", slog.String("cookie", "LEAK4"))).Info("m")
		l.Info("m", slog.Group("token", slog.String("value", "LEAK5")))
	})
	if strings.Contains(out, "LEAK") {
		t.Errorf("nested value leaked: %s", out)
	}
	if !strings.Contains(out, "sid-ok") || !strings.Contains(out, "group:a@example.com") {
		t.Errorf("over-redaction: %s", out)
	}
}

func TestRedactionURLQueryAndUserinfo(t *testing.T) {
	out := logLine(t, func(l *slog.Logger) {
		l.Info("cb", "url", "https://lg.example.com/auth/callback?code=LEAK1&state=LEAK2&next=%2Fhome")
		l.Info("db", "dsn", "postgres://user:LEAK3@db:5432/x?sslmode=disable&password=LEAK4")
		l.Info("err", "err", errors.New(`Get "https://dex/token?client_secret=LEAK5&ok=1": boom`))
		l.Info("map", "m", map[string]any{"authorization": "LEAK6", "inner": map[string]string{"token": "LEAK7"}, "ok": "fine"})
		l.Info("sl", "u", []string{"https://x/?nonce=LEAK8"})
	})
	if strings.Contains(out, "LEAK") {
		t.Errorf("leak: %s", out)
	}
	for _, want := range []string{"next=%2Fhome", "sslmode=disable", "ok=1", "fine", "db:5432"} {
		if !strings.Contains(out, want) {
			t.Errorf("lost %q: %s", want, out)
		}
	}
}

func TestMetricNamesExact(t *testing.T) {
	reg := prometheus.NewPedanticRegistry()
	observability.NewMetrics(reg)
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range fams {
		got[f.GetName()] = true
	}
	want := []string{"opa_decision_errors", "opa_denials", "terraform_blocks", "ownership_unknown_blocks", "provider_write_errors",
		"webhook_replay_rejected", "approvals_waiting_seconds", "provisioning_seconds", "grant_activation_lag_seconds", "revocation_latency_seconds"}
	for _, w := range want {
		if !got["leasegate_"+w] {
			t.Errorf("missing leasegate_%s", w)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("second NewMetrics on same registry must panic (registered once)")
		}
	}()
	observability.NewMetrics(reg)
}

func TestMetricsAbsentFromPublicMux(t *testing.T) {
	pub := httpserver.New(httpserver.Config{Version: "t"})
	for _, p := range []string{"/metrics", "/metrics/", "/METRICS", "/%6detrics"} {
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "leasegate_") {
			t.Errorf("public mux serves %s: %d", p, rec.Code)
		}
	}
	srv := observability.NewMetricsServer(":0", prometheus.NewRegistry())
	for p, want := range map[string]int{"/metrics": 200, "/": 404, "/health/ready": 404} {
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != want {
			t.Errorf("metrics server %s = %d, want %d", p, rec.Code, want)
		}
	}
}

func TestReadyHidesErrorDetail(t *testing.T) {
	bad := func(context.Context) error { return errors.New("dial tcp 10.0.0.5: secret-host") }
	rec := httptest.NewRecorder()
	observability.NewHealth(map[string]observability.Check{"db": bad}).Ready().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 503 || strings.Contains(rec.Body.String(), "secret-host") || !strings.Contains(rec.Body.String(), "db") {
		t.Errorf("%d %q", rec.Code, rec.Body.String())
	}
}

func TestPolicyCheck(t *testing.T) {
	loaded := false
	c := observability.PolicyCheck(func() bool { return loaded })
	if c(context.Background()) == nil {
		t.Error("policy not loaded must fail")
	}
	loaded = true
	if err := c(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestLatestMigrationVersion(t *testing.T) {
	v, err := observability.LatestMigration(fstest.MapFS{"00001_a.sql": {}, "00007_b.sql": {}, "migrations.go": {}, "00003_c.sql": {}})
	if err != nil || v != 7 {
		t.Errorf("v=%d err=%v", v, err)
	}
	if _, err := observability.LatestMigration(fstest.MapFS{"x.go": {}}); err == nil {
		t.Error("no migrations must error")
	}
}

// Values that are neither strings nor plain maps are redacted too: URLs
// (OIDC callback code/state), headers, and structs with secret fields.
func TestRedactionNonStringValues(t *testing.T) {
	u, _ := url.Parse("https://lg.example.com/auth/callback?code=LEAK1&state=LEAK2&ok=1")
	type creds struct {
		User     string
		Password string
		Nested   map[string][]string
	}
	out := logLine(t, func(l *slog.Logger) {
		l.Info("m", "url", u, "u2", *u,
			"hdr", http.Header{"Authorization": {"Bearer LEAK3"}, "Cookie": {"LEAK4"}, "Accept": {"text/plain"}},
			"vals", map[string][]string{"token": {"LEAK5"}},
			"c", creds{User: "alice", Password: "LEAK6", Nested: map[string][]string{"client_secret": {"LEAK7"}}},
			"p", &creds{Password: "LEAK8"})
	})
	if strings.Contains(out, "LEAK") || !strings.Contains(out, "alice") || !strings.Contains(out, "text/plain") || !strings.Contains(out, "ok=1") {
		t.Errorf("log line %s", out)
	}
}
