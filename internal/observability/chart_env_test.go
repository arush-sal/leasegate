package observability_test

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
)

// tunable lists the config env names operators may set through chart values.tuning. Every other
// name config reads is chart-owned, secret or dev-only and MUST be in the chart's reserved list
// (deploy/helm/leasegate/templates/_helpers.tpl). A new config env fails this test until it is
// classified here or reserved there.
var tunable = []string{
	"LEASEGATE_AUTH_GROUP_CACHE_TTL", "LEASEGATE_AUTH_GROUP_STALE_GRACE",
	"LEASEGATE_GUARD_EVIDENCE_TTL",
	"LEASEGATE_JOBS_GRACE", "LEASEGATE_JOBS_RECONCILE_EVERY", "LEASEGATE_JOBS_OVERDUE_EVERY", "LEASEGATE_JOBS_JOB_TIMEOUT",
	"LEASEGATE_JOBS_RESCUE_AFTER", "LEASEGATE_JOBS_DISCARDED_RETENTION", "LEASEGATE_JOBS_VERIFY_TIMEOUT", "LEASEGATE_JOBS_INVITE_TTL", "LEASEGATE_JOBS_MAX_WORKERS",
	"LEASEGATE_JOBS_DISCOVERY_BUDGET",
	"LEASEGATE_OUTBOX_POLL_EVERY", "LEASEGATE_OUTBOX_LEASE", "LEASEGATE_OUTBOX_MAX_ATTEMPTS",
	"LEASEGATE_POLICY_EVAL_TIMEOUT", "LEASEGATE_POLICY_MAX_ROLE_AGE", "LEASEGATE_POLICY_DEFAULT_REQUEST_DURATION",
	"LEASEGATE_RATE_LIMIT_WRITES_PER_ACTOR_PER_MINUTE",
	"LEASEGATE_SESSION_IDLE_TTL", "LEASEGATE_SESSION_ABSOLUTE_TTL",
	"LEASEGATE_APPROVAL_TIMEOUT", "LEASEGATE_APPROVAL_REMINDER_EVERY", "LEASEGATE_EMERGENCY_MAX_PER_DAY",
	"LEASEGATE_SLACK_REPLAY_WINDOW",
}

func chartReserved(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("../../deploy/helm/leasegate/templates/_helpers.tpl")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`\$reserved := list ([^\n]*?) -?\}\}`).FindSubmatch(b)
	if m == nil {
		t.Fatal("reserved list not found in _helpers.tpl")
	}
	var out []string
	for _, q := range regexp.MustCompile(`"(LEASEGATE_[A-Z0-9_]+)"`).FindAllSubmatch(m[1], -1) {
		out = append(out, string(q[1]))
	}
	return out
}

func TestChartReservedCoversConfigEnv(t *testing.T) {
	asked := map[string]bool{}
	_, _ = config.Load(func(n string) string { asked[n] = true; return "" })
	var names []string // a leaf N is read as both N and N_FILE
	for n := range asked {
		if asked[n+"_FILE"] {
			names = append(names, n)
		}
	}
	if len(names) < 30 {
		t.Fatalf("discovered only %d config env names", len(names))
	}
	reserved := chartReserved(t)
	for _, n := range names {
		switch in, res := slices.Contains(tunable, n), slices.Contains(reserved, n); {
		case in && res:
			t.Errorf("%s is both tunable and reserved", n)
		case !in && !res:
			t.Errorf("%s is neither tunable nor reserved: classify it", n)
		}
	}
	for _, n := range tunable {
		if !slices.Contains(names, n) {
			t.Errorf("tunable %s is not a config env", n)
		}
	}
}
