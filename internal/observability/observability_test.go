package observability_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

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
}
