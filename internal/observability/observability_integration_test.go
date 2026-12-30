//go:build integration

package observability_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
	"github.com/arush-sal/leasegate/migrations"
)

func mustExec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
}

// seedGrant inserts a request+grant. activatedAgo < 0 means never activated.
func seedGrant(t *testing.T, pool *pgxpool.Pool, ident uuid.UUID, state string, activatedAgo time.Duration) uuid.UUID {
	t.Helper()
	rid, gid := uuid.New(), uuid.New()
	mustExec(t, pool, `INSERT INTO requests (id, requester_id, beneficiary_id, source_channel, provider, edge_key, entitlement, scope_hash, duration_seconds, status)
		VALUES ($1::uuid,$2::uuid,$2::uuid,'web','mock','e:'||$1::text,'{}','h',3600,'APPROVED')`, rid, ident)
	if activatedAgo < 0 {
		mustExec(t, pool, `INSERT INTO grants (id, request_id, state, provider, edge_key, entitlement, approved_duration_seconds, approved_diff_hash)
			VALUES ($1::uuid,$2::uuid,$3::text,'mock','e:'||$2::uuid::text,'{}',3600,'d')`, gid, rid, state)
		return gid
	}
	mustExec(t, pool, `INSERT INTO grants (id, request_id, state, provider, edge_key, entitlement, approved_duration_seconds, approved_diff_hash, activated_at, expires_at, revoke_verified_at)
		VALUES ($1::uuid,$2::uuid,$3::text,'mock','e:'||$2::uuid::text,'{}',3600,'d', now() - $4::interval, now() - $4::interval + interval '3600 seconds',
		        CASE WHEN $3='REVOKED' THEN now() END)`, gid, rid, state, activatedAgo.String())
	return gid
}

func TestDBCollectorSeededValues(t *testing.T) {
	pool := pgtest.Migrated(t)
	ident := uuid.New()
	mustExec(t, pool, `INSERT INTO identities (id, issuer, subject, connector_id, email) VALUES ($1,'i','s','c','a@example.com')`, ident)
	for range 2 {
		rid := uuid.New()
		mustExec(t, pool, `INSERT INTO requests (id, requester_id, beneficiary_id, source_channel, provider, edge_key, entitlement, scope_hash, duration_seconds, status)
			VALUES ($1::uuid,$2::uuid,$2::uuid,'web','mock','p:'||$1::text,'{}','h',3600,'PENDING_APPROVAL')`, rid, ident)
	}
	// Every gauge gets a distinct value (1..7) so a swapped column or name is caught.
	live := seedGrant(t, pool, ident, "ACTIVE", 10*time.Minute)
	seedGrant(t, pool, ident, "ACTIVE", 5*time.Minute)
	seedGrant(t, pool, ident, "ACTIVE", 2*time.Hour)               // expired, still ACTIVE
	seedGrant(t, pool, ident, "EXPIRED", 2*time.Hour)              // each remaining expired-unrevoked state counts
	seedGrant(t, pool, ident, "REVOKING", 2*time.Hour)             //
	seedGrant(t, pool, ident, "VERIFY_REVOKE", 2*time.Hour)        //
	seedGrant(t, pool, ident, "REVOKE_OVERDUE", 3*time.Hour)       // expired, overdue
	seedGrant(t, pool, ident, "REVOKED", 3*time.Hour)              // done: counts nowhere
	seedGrant(t, pool, ident, "PLANNED", -1)                       // not active
	for i, ack := range []bool{false, true, false, false, false} { // 4 unacknowledged
		mustExec(t, pool, `INSERT INTO job_dead_letters (river_job_id, kind, args, acknowledged_by, acknowledged_at)
			VALUES ($1,'k','{}', CASE WHEN $2 THEN $3::uuid END, CASE WHEN $2 THEN now() END)`, i+1, ack, ident)
	}
	for _, rs := range []string{"OPEN", "OPEN", "OPEN", "OPEN", "OPEN", "OPEN", "RESOLVED"} { // 6 open
		mustExec(t, pool, `INSERT INTO drift_events (provider, edge_key, kind, review_status) VALUES ('mock','e','k',$1)`, rs)
	}
	// 7 orphans: broker-created, present, no ACTIVE ref (5 never referenced, 2 only RELEASED refs).
	for i := range 5 {
		mustExec(t, pool, `INSERT INTO provider_assignments (provider, edge_key, broker_created, state) VALUES ('mock',$1,true,'PRESENT_VERIFIED')`, fmt.Sprintf("o%d", i))
	}
	for i := range 2 {
		var aid uuid.UUID
		if err := pool.QueryRow(context.Background(), `INSERT INTO provider_assignments (provider, edge_key, broker_created, state) VALUES ('mock',$1,true,'PRESENT_VERIFIED') RETURNING id`, fmt.Sprintf("r%d", i)).Scan(&aid); err != nil {
			t.Fatal(err)
		}
		mustExec(t, pool, `INSERT INTO grant_assignment_refs (grant_id, assignment_id, state, released_at) VALUES ($1,$2,'RELEASED',now())`, live, aid)
	}
	owned := uuid.New()
	mustExec(t, pool, `INSERT INTO provider_assignments (id, provider, edge_key, broker_created, state) VALUES ($1,'mock','w',true,'PRESENT_VERIFIED')`, owned)
	mustExec(t, pool, `INSERT INTO provider_assignments (provider, edge_key, broker_created, state, removable) VALUES ('mock','gone',true,'REMOVED_VERIFIED', false)`)
	// Preexisting/external access is never ours to count (SEC-003).
	mustExec(t, pool, `INSERT INTO provider_assignments (provider, edge_key, broker_created, state) VALUES ('mock','external',false,'PRESENT_VERIFIED')`)
	mustExec(t, pool, `INSERT INTO grant_assignment_refs (grant_id, assignment_id) VALUES ($1,$2)`, live, owned)

	// 8 pending outbox messages (plus 1 delivered, 1 failed); 9 failed notification deliveries (plus 1 pending).
	for i, st := range []string{"PENDING", "PENDING", "PENDING", "PENDING", "PENDING", "PENDING", "PENDING", "PENDING", "DELIVERED", "FAILED"} {
		var oid uuid.UUID
		if err := pool.QueryRow(context.Background(), `INSERT INTO outbox (topic, key, payload, state, delivered_at)
			VALUES ('t',$1,'{}',$2::text, CASE WHEN $2='DELIVERED' THEN now() END) RETURNING id`, fmt.Sprint(i), st).Scan(&oid); err != nil {
			t.Fatal(err)
		}
		if i == 9 {
			for j := range 10 {
				ds := "FAILED"
				if j == 9 {
					ds = "PENDING"
				}
				r := uuid.New()
				mustExec(t, pool, `INSERT INTO identities (id, issuer, subject, connector_id, email) VALUES ($1::uuid,'i',$1::text,'c','n@example.com')`, r)
				mustExec(t, pool, `INSERT INTO notification_deliveries (outbox_id, channel, recipient_id, template, state) VALUES ($1,'email',$2,'t',$3)`, oid, r, ds)
			}
		}
	}

	reg := prometheus.NewPedanticRegistry()
	observability.RegisterDBCollector(reg, pool)
	want := map[string]float64{"requests_pending": 2, "grants_active": 3, "grants_expired_unrevoked": 5, "revocation_overdue": 1,
		"jobs_deadlettered": 4, "drift_events": 6, "orphaned_temporary_resources": 7, "outbox_pending": 8, "notifications_failed": 9}
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range fams {
		got[f.GetName()] = f.GetMetric()[0].GetGauge().GetValue()
	}
	for k, v := range want {
		if got["leasegate_"+k] != v {
			t.Errorf("leasegate_%s = %v, want %v", k, got["leasegate_"+k], v)
		}
	}
	if n := len(fams); n != len(want) {
		t.Errorf("%d series, want %d", n, len(want))
	}
}

func TestDBCollectorFailsVisiblyWhenDBDown(t *testing.T) {
	pool := pgtest.Migrated(t)
	reg := prometheus.NewPedanticRegistry()
	observability.RegisterDBCollector(reg, pool)
	pool.Close()
	if _, err := reg.Gather(); err == nil {
		t.Error("scrape with DB down must error, not report zeros")
	}
}

func TestReadinessChecks(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Migrated(t)
	latest := int64(18)
	if err := observability.DBCheck(pool)(ctx); err != nil {
		t.Error(err)
	}
	if err := observability.MigrationsCheck(pool, latest)(ctx); err != nil {
		t.Errorf("migrated DB not ready: %v", err)
	}
	if observability.MigrationsCheck(pool, latest+1)(ctx) == nil {
		t.Error("migrations behind must fail readiness")
	}
	// Fresh DB: no goose table at all.
	fresh, err := pgxpool.New(ctx, pgtest.NewDB(t))
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if observability.MigrationsCheck(fresh, latest)(ctx) == nil {
		t.Error("unmigrated DB must fail readiness")
	}
	if v, err := observability.LatestMigration(migrations.FS); err != nil || v != latest {
		t.Errorf("LatestMigration = %d, %v", v, err)
	}
	pool.Close()
	if observability.DBCheck(pool)(ctx) == nil {
		t.Error("DB down must fail readiness")
	}
}

func TestParentProtectedGauge(t *testing.T) {
	pool := pgtest.Migrated(t)
	mustExec(t, pool, `INSERT INTO identities (issuer, subject, connector_id, email) VALUES ('i','s','c','a@example.com')`)
	for name, c := range map[string]struct{ tagged, design bool }{"hit": {true, false}, "design": {true, true}, "clean": {false, false}} {
		key := "aws/111122223333/eks/us-west-2/" + name
		mustExec(t, pool, `INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key, protect_tag_value, eks_config, protected_by_design)
			VALUES ('eks', $1, 'approved', (SELECT id FROM identities LIMIT 1), now(), 'k', 'v', '{}', $2)`, key, c.design)
		mustExec(t, pool, `WITH r AS (INSERT INTO resources (provider, key, kind) VALUES ('eks', $1, 'resource') RETURNING id)
			INSERT INTO protected_resources (resource_id, key, source, tag_protected, observed_at, evidence_digest)
			SELECT id, $1, 'DISCOVERY_TAG', $2, now(), 'sha256:x' FROM r`, key, c.tagged)
	}
	reg := prometheus.NewPedanticRegistry()
	observability.RegisterParentProtectedCollector(reg, pool)
	fams, err := reg.Gather()
	if err != nil || len(fams) != 1 {
		t.Fatalf("%v %d", err, len(fams))
	}
	got := map[string]float64{}
	for _, m := range fams[0].GetMetric() {
		got[m.GetLabel()[0].GetValue()[len("aws/111122223333/eks/us-west-2/"):]] = m.GetGauge().GetValue()
	}
	if got["hit"] != 1 || got["design"] != 0 || got["clean"] != 0 || len(got) != 3 {
		t.Fatalf("%v", got)
	}
}

func TestDiscoveryGauges(t *testing.T) {
	pool := pgtest.Migrated(t)
	mustExec(t, pool, `INSERT INTO identities (issuer, subject, connector_id, email) VALUES ('i','s','c','a@example.com')`)
	done := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		row       bool
		completed *time.Time
		err       *string
	}{"never": {}, "touched": {row: true}, "ok": {row: true, completed: &done}, "failing": {row: true, completed: &done, err: ptr("boom")}} {
		mustExec(t, pool, `INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key, protect_tag_value)
			VALUES ('mock', $1, 'approved', (SELECT id FROM identities LIMIT 1), now(), 'k', 'v')`, name)
		if c.row {
			mustExec(t, pool, `INSERT INTO scope_discovery (scope_id, last_pass_completed_at, last_error, last_error_at)
				SELECT id, $2, $3::text, CASE WHEN $3::text IS NOT NULL THEN now() END FROM approved_provider_scopes WHERE scope_key = $1`, name, c.completed, c.err)
		}
	}
	mustExec(t, pool, `INSERT INTO approved_provider_scopes (provider, scope_key) VALUES ('github', 'pending-org')`) // not approved: no series
	reg := prometheus.NewPedanticRegistry()
	observability.RegisterDiscoveryCollector(reg, pool)
	fams, err := reg.Gather()
	if err != nil || len(fams) != 2 {
		t.Fatalf("%v %d", err, len(fams))
	}
	got := map[string]float64{}
	for _, f := range fams {
		for _, m := range f.GetMetric() {
			l := map[string]string{}
			for _, p := range m.GetLabel() {
				l[p.GetName()] = p.GetValue()
			}
			if l["provider"] != "mock" {
				t.Fatalf("labels %v", l)
			}
			got[f.GetName()[len("leasegate_scope_discovery_"):]+"/"+l["scope"]] = m.GetGauge().GetValue()
		}
	}
	ts := float64(done.Unix())
	want := map[string]float64{"last_success_timestamp_seconds/never": 0, "last_success_timestamp_seconds/touched": 0,
		"last_success_timestamp_seconds/ok": ts, "last_success_timestamp_seconds/failing": ts,
		"failing/never": 0, "failing/touched": 0, "failing/ok": 0, "failing/failing": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	pool.Close()
	if _, err := reg.Gather(); err == nil {
		t.Error("scrape with DB down must error, not report zeros")
	}
}

func ptr[T any](v T) *T { return &v }
