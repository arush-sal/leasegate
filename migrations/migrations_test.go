//go:build integration

package migrations_test

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
	"github.com/arush-sal/leasegate/migrations"
)

func userTables(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	rows, _ := pool.Query(context.Background(),
		`SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'goose_db_version' ORDER BY 1`)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// TestUpDownUpPerStep applies each migration, rolls it back, re-applies it,
// then rolls everything back to zero and up again (Postgres 18.7).
func TestUpDownUpPerStep(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, pgtest.NewDB(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	p, err := migrations.NewProvider(db)
	if err != nil {
		t.Fatal(err)
	}
	sources := p.ListSources()
	if len(sources) != 16 {
		t.Fatalf("got %d migrations, want 16", len(sources))
	}
	for _, s := range sources {
		before := userTables(t, pool)
		if _, err := p.UpByOne(ctx); err != nil {
			t.Fatalf("up %d: %v", s.Version, err)
		}
		after := userTables(t, pool)
		if _, err := p.Down(ctx); err != nil {
			t.Fatalf("down %d: %v", s.Version, err)
		}
		if got := userTables(t, pool); !slices.Equal(got, before) {
			t.Fatalf("down %d left %v, want %v", s.Version, got, before)
		}
		if _, err := p.UpByOne(ctx); err != nil {
			t.Fatalf("re-up %d: %v", s.Version, err)
		}
		if got := userTables(t, pool); !slices.Equal(got, after) {
			t.Fatalf("re-up %d gave %v, want %v", s.Version, got, after)
		}
	}
	if _, err := p.DownTo(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := userTables(t, pool); len(got) != 0 {
		t.Fatalf("down to 0 left %v", got)
	}
	var fns int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'`).Scan(&fns); err != nil || fns != 0 {
		t.Fatalf("down to 0 left %d functions (%v)", fns, err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
}

var literal = regexp.MustCompile(`'([^']*)'`)

// checkValues returns the quoted literals of the column CHECK <table>_<col>_check.
func checkValues(t *testing.T, pool *pgxpool.Pool, table, col string) []string {
	t.Helper()
	var def string
	err := pool.QueryRow(context.Background(), `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname=$1`,
		table+"_"+col+"_check").Scan(&def)
	if err != nil {
		t.Fatalf("%s.%s: %v", table, col, err)
	}
	var out []string
	for _, m := range literal.FindAllStringSubmatch(def, -1) {
		out = append(out, m[1])
	}
	slices.Sort(out)
	return out
}

func sorted[S ~string](v []S) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = string(s)
	}
	slices.Sort(out)
	return out
}

// TestCheckParity: every Go enum equals its SQL CHECK list, both directions.
func TestCheckParity(t *testing.T) {
	pool := pgtest.Migrated(t)
	cases := []struct {
		table, col string
		want       []string
	}{
		{"requests", "status", sorted(domain.RequestStates)},
		{"grants", "state", sorted(domain.GrantStates)},
		{"grants", "reason_code", sorted(domain.ReasonCodes)},
		{"audit_events", "actor_kind", sorted(domain.ActorKinds)},
		{"sessions", "roles", sorted(domain.Roles)},
	}
	for _, tbl := range []string{"identity_mappings", "approved_provider_scopes", "resources", "requests", "grants",
		"provider_assignments", "drift_events"} {
		cases = append(cases, struct {
			table, col string
			want       []string
		}{tbl, "provider", sorted(domain.ProviderKinds)})
		if tbl == "identity_mappings" {
			cases[len(cases)-1].want = sorted(domain.MappingProviders)
		}
		if tbl == "identity_mappings" {
			cases[len(cases)-1].want = sorted(domain.MappingProviders)
		}
	}
	for _, c := range cases {
		if got := checkValues(t, pool, c.table, c.col); !slices.Equal(got, c.want) {
			t.Errorf("%s.%s CHECK %v != Go %v", c.table, c.col, got, c.want)
		}
	}
}

type fx struct {
	t    *testing.T
	pool *pgxpool.Pool
}

func (f fx) one(sql string, args ...any) (id string) {
	f.t.Helper()
	if err := f.pool.QueryRow(context.Background(), sql, args...).Scan(&id); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
	return id
}

func (f fx) exec(sql string, args ...any) error {
	_, err := f.pool.Exec(context.Background(), sql, args...)
	return err
}

func (f fx) identity() string {
	return f.one(`INSERT INTO identities(issuer,subject,connector_id,email) VALUES('https://dex', gen_random_uuid()::text, 'google', 'a@example.com') RETURNING id::text`)
}

func (f fx) request(who string) string {
	return f.one(`INSERT INTO requests(requester_id,beneficiary_id,source_channel,provider,edge_key,entitlement,scope_hash,duration_seconds,status)
		VALUES($1,$1,'web','mock','mock/s/edge/1','{"kind":"k","permission":"read"}','sha256:x',3600,'PENDING_APPROVAL') RETURNING id::text`, who)
}

func (f fx) grant(req string) string {
	return f.one(`INSERT INTO grants(request_id,provider,edge_key,entitlement,approved_duration_seconds,approved_diff_hash)
		VALUES($1,'mock','mock/s/edge/1','{}',3600,'sha256:x') RETURNING id::text`, req)
}

func wantCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != code {
		t.Errorf("%s: got %v, want SQLSTATE %s", name, err, code)
	}
}

const (
	checkViolation  = "23514"
	uniqueViolation = "23505"
	insufficient    = "42501"
)

// TestConstraints: the database itself refuses unsafe rows (F.10).
func TestConstraints(t *testing.T) {
	pool := pgtest.Migrated(t)
	f := fx{t, pool}
	who := f.identity()
	req := f.request(who)
	g := f.grant(req)

	// FLOW-002: every PENDING_APPROVAL row has an approval deadline.
	if n := f.one(`SELECT count(*)::text FROM requests WHERE id=$1 AND approval_expires_at > now()`, req); n != "1" {
		t.Errorf("pending request without a future default deadline")
	}
	wantCode(t, "pending without deadline", f.exec(`UPDATE requests SET approval_expires_at=NULL WHERE id=$1`, req), checkViolation)

	wantCode(t, "ACTIVE without activated_at", f.exec(`UPDATE grants SET state='ACTIVE' WHERE id=$1`, g), checkViolation)
	wantCode(t, "REVOKED without revoke_verified_at", f.exec(`UPDATE grants SET state='REVOKED' WHERE id=$1`, g), checkViolation)
	wantCode(t, "expires_at != activated_at+duration",
		f.exec(`UPDATE grants SET activated_at=now(), expires_at=now()+interval '2 hours' WHERE id=$1`, g), checkViolation)
	if err := f.exec(`UPDATE grants SET state='ACTIVE', activated_at=now(), expires_at=now()+interval '3600 seconds' WHERE id=$1`, g); err != nil {
		t.Errorf("valid activation: %v", err)
	}
	wantCode(t, "early revoke without reason",
		f.exec(`UPDATE grants SET early_revoked_at=now(), early_revoked_by=$2 WHERE id=$1`, g, who), checkViolation)
	wantCode(t, "grant scope update", f.exec(`UPDATE grants SET edge_key='other' WHERE id=$1`, g), checkViolation)
	wantCode(t, "grant diff hash update", f.exec(`UPDATE grants SET approved_diff_hash='sha256:y' WHERE id=$1`, g), checkViolation)
	wantCode(t, "unknown grant state", f.exec(`UPDATE grants SET state='DONE' WHERE id=$1`, g), checkViolation)

	wantCode(t, "emergency request > 3600", f.exec(`INSERT INTO requests(requester_id,beneficiary_id,source_channel,provider,edge_key,entitlement,scope_hash,duration_seconds,emergency,status)
		VALUES($1,$1,'web','mock','e','{}','h',3601,true,'APPROVED')`, who), checkViolation)
	req2 := f.request(who)
	wantCode(t, "emergency grant > 3600", f.exec(`INSERT INTO grants(request_id,provider,edge_key,entitlement,approved_duration_seconds,emergency,approved_diff_hash)
		VALUES($1,'mock','e','{}',3601,true,'h')`, req2), checkViolation)

	for _, col := range []string{"requester_id=gen_random_uuid()", "beneficiary_id=gen_random_uuid()", "provider='aws'",
		"edge_key='x'", `entitlement='{"kind":"k","permission":"admin"}'`, "scope_hash='sha256:y'"} {
		wantCode(t, "request scope "+col, f.exec(`UPDATE requests SET `+col+` WHERE id=$1`, req), checkViolation)
	}
	if err := f.exec(`UPDATE requests SET status='APPROVED', version=version+1 WHERE id=$1`, req); err != nil {
		t.Errorf("status update: %v", err)
	}

	wantCode(t, "REJECT without reason", f.exec(`INSERT INTO approvals(request_id,approver_id,decision,request_version,rejection_reason,policy_revision)
		VALUES($1,$2,'REJECT',1,'  ','sha256:p')`, req2, who), checkViolation)
	wantCode(t, "REJECT with NULL reason", f.exec(`INSERT INTO approvals(request_id,approver_id,decision,request_version,policy_revision)
		VALUES($1,$2,'REJECT',1,'sha256:p')`, req2, who), checkViolation)
	wantCode(t, "APPROVE without duration", f.exec(`INSERT INTO approvals(request_id,approver_id,decision,request_version,policy_revision)
		VALUES($1,$2,'APPROVE',1,'sha256:p')`, req2, who), checkViolation)
	wantCode(t, "broader-scope ack without review digest", f.exec(`INSERT INTO approvals(request_id,approver_id,decision,request_version,approved_duration_seconds,policy_revision,broader_scope_acknowledged)
		VALUES($1,$2,'APPROVE',1,60,'sha256:p',true)`, req2, who), checkViolation)
	wantCode(t, "malformed review digest", f.exec(`INSERT INTO approvals(request_id,approver_id,decision,request_version,approved_duration_seconds,policy_revision,iam_review_digest)
		VALUES($1,$2,'APPROVE',1,60,'sha256:p','sha256:short')`, req2, who), checkViolation)

	if err := f.exec(`INSERT INTO provider_assignments(provider,edge_key,broker_created,state) VALUES('mock','mock/s/edge/1',true,'PRESENT_VERIFIED')`); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "duplicate live edge", f.exec(`INSERT INTO provider_assignments(provider,edge_key,broker_created,state) VALUES('mock','mock/s/edge/1',false,'OBSERVED')`), uniqueViolation)
	if err := f.exec(`UPDATE provider_assignments SET state='REMOVED_VERIFIED' WHERE edge_key='mock/s/edge/1'`); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(`INSERT INTO provider_assignments(provider,edge_key,broker_created,state) VALUES('mock','mock/s/edge/1',false,'OBSERVED')`); err != nil {
		t.Errorf("edge after REMOVED_VERIFIED: %v", err)
	}
	wantCode(t, "observed edge removable", f.exec(`INSERT INTO provider_assignments(provider,edge_key,broker_created,state,removable) VALUES('mock','e2',false,'OBSERVED',true)`), checkViolation)

	op := f.one(`INSERT INTO provider_operations(grant_id,kind,edge_key,approved_diff_hash) VALUES($1,'APPLY','mock/s/edge/1','sha256:x') RETURNING id::text`, g)
	wantCode(t, "operation identity update", f.exec(`UPDATE provider_operations SET kind='REVOKE' WHERE id=$1`, op), checkViolation)
	if err := f.exec(`UPDATE provider_operations SET state='SENT', attempts=attempts+1 WHERE id=$1`, op); err != nil {
		t.Errorf("operation state update: %v", err)
	}

	if err := f.exec(`INSERT INTO audit_events(entity_type,entity_id,seq,actor_kind,origin,action,prev_hash,hash,occurred_at)
		VALUES('grant',$1,1,'worker','worker','x','','h1',now())`, g); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "audit UPDATE", f.exec(`UPDATE audit_events SET action='y'`), insufficient)
	wantCode(t, "audit DELETE", f.exec(`DELETE FROM audit_events`), insufficient)
	wantCode(t, "audit TRUNCATE", f.exec(`TRUNCATE audit_events`), insufficient)

	res := f.one(`INSERT INTO resources(provider,key,kind) VALUES('mock','mock/s/res/1','resource') RETURNING id::text`)
	edge := f.one(`INSERT INTO resources(provider,key,kind,parent_keys) VALUES('mock','mock/s/edge/9','edge','{mock/s/res/1}') RETURNING id::text`)
	wantCode(t, "edge without parents", f.exec(`INSERT INTO resources(provider,key,kind) VALUES('mock','mock/s/edge/0','edge')`), checkViolation)
	wantCode(t, "selection without reason", f.exec(`INSERT INTO protected_resources(resource_id,key,source,observed_at,admin_selection,selected_by,selected_at,evidence_digest)
		VALUES($1,'mock/s/res/1','ADMIN_SELECTION',now(),'MANAGEABLE',$2,now(),'d')`, res, who), checkViolation)
	if err := f.exec(`INSERT INTO protected_resources(resource_id,key,source,observed_at,evidence_digest,ttl_seconds) VALUES($1,'mock/s/edge/9','DISCOVERY_TAG',now(),'d',60)`, edge); err == nil {
		t.Error("edge rows must not be taggable or selectable")
	}
	wantCode(t, "approved scope without tag", f.exec(`INSERT INTO approved_provider_scopes(provider,scope_key,status,approved_by,approved_at) VALUES('mock','s','approved',$1,now())`, who), checkViolation)
}
