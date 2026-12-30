package jobs_test

import (
	"context"
	"encoding/json/v2"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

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
