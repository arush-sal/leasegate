package jobs_test

import (
	"context"
	"encoding/json/v2"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/arush-sal/leasegate/internal/jobs"
)

func TestArgsContract(t *testing.T) {
	type insertOpts interface {
		river.JobArgs
		InsertOpts() river.InsertOpts
	}
	id := uuid.MustParse("0195d1a0-0000-7000-8000-000000000001")
	for _, c := range []struct {
		args     insertOpts
		kind     string
		priority int
		json     string
	}{
		{jobs.ProvisionArgs{GrantID: id}, "provision_grant", 2, `{"grant_id":"` + id.String() + `"}`},
		{jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeExpire}, "revoke_grant", 1, `{"grant_id":"` + id.String() + `","op":"expire"}`},
		{jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeForce, Force: true, Operator: &id, Reason: "incident"}, "revoke_grant", 1,
			`{"grant_id":"` + id.String() + `","op":"force","force":true,"operator_id":"` + id.String() + `","reason":"incident"}`},
		{jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeRetry}, "revoke_grant", 1, `{"grant_id":"` + id.String() + `","op":"admin_retry"}`},
		{jobs.RecoverOperationArgs{OperationID: id}, "recover_operation", 1, `{"operation_id":"` + id.String() + `"}`},
		{jobs.ReconcileArgs{}, "reconcile", 1, `{}`},
		{jobs.DiscoverArgs{}, "discover_scope", 3, `{}`},
		{jobs.DiscoverScopeArgs{ScopeID: id}, "discover_one_scope", 3, `{"scope_id":"` + id.String() + `"}`},
		{jobs.JanitorArgs{}, "janitor", 4, `{}`},
		{jobs.ApprovalSweepArgs{}, "approval_sweep", 2, `{}`},
	} {
		if c.args.Kind() != c.kind {
			t.Errorf("%T kind %q, want %q", c.args, c.args.Kind(), c.kind)
		}
		o := c.args.InsertOpts()
		if o.Priority != c.priority || !o.UniqueOpts.ByArgs {
			t.Errorf("%T opts %+v", c.args, o)
		}
		b, err := json.Marshal(c.args)
		if err != nil || string(b) != c.json {
			t.Errorf("%T json %s %v, want %s", c.args, b, err, c.json)
		}
	}
}

// An admin recovery job (force, retry) dedupes only against a live job for
// the grant: a finished one never blocks the next admin action. Ordinary
// revoke jobs keep River's default (finished jobs dedupe too).
func TestAdminRevokeJobsUniqueWhileLive(t *testing.T) {
	id := uuid.New()
	for _, op := range []string{jobs.RevokeForce, jobs.RevokeRetry} {
		st := jobs.RevokeArgs{GrantID: id, Op: op}.InsertOpts().UniqueOpts.ByState
		if len(st) == 0 || slices.Contains(st, rivertype.JobStateCompleted) || slices.Contains(st, rivertype.JobStateDiscarded) ||
			slices.Contains(st, rivertype.JobStateCancelled) || !slices.Contains(st, rivertype.JobStateRunning) {
			t.Errorf("%s unique states %v", op, st)
		}
	}
	if st := (jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeExpire}).InsertOpts().UniqueOpts.ByState; st != nil {
		t.Errorf("expire unique states %v, want River's default", st)
	}
}

func TestNewInsertClient(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	c, err := jobs.NewInsertClient(pool)
	if err != nil || c == nil {
		t.Fatalf("NewInsertClient: %v", err)
	}
	if err := c.Start(context.Background()); err == nil {
		t.Error("an insert-only client must not start workers")
	}
}
