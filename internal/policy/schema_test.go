package policy_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

// matchSchema validates doc with OPA's json.match_schema builtin (no extra
// dependency). Note: OPA's validator implements drafts 4/6/7; the schemas only
// use keywords whose meaning is identical in draft 2020-12.
func matchSchema(t *testing.T, schemaFile string, doc any) (bool, any) {
	t.Helper()
	b, err := os.ReadFile("../../schemas/" + schemaFile) //nolint:gosec // G304: test fixture path from constant callers
	if err != nil {
		t.Fatal(err)
	}
	var schema any
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	rs, err := rego.New(
		rego.Query("x := json.match_schema(input.doc, input.schema)"),
		rego.Input(map[string]any{"doc": doc, "schema": schema}),
	).Eval(context.Background())
	if err != nil || len(rs) != 1 {
		t.Fatalf("match_schema: %v %v", rs, err)
	}
	res := rs[0].Bindings["x"].([]any)
	return res[0].(bool), res[1]
}

func roundTrip(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFixturesMatchInputSchema(t *testing.T) {
	files, _ := fs.Glob(fixtureFS, "*/*/*/input.json")
	for _, f := range files {
		t.Run(f, func(t *testing.T) {
			b, _ := fs.ReadFile(fixtureFS, f)
			var raw any
			if err := json.Unmarshal(b, &raw); err != nil {
				t.Fatal(err)
			}
			ok, errs := matchSchema(t, "policy-input.json", raw)
			if strings.HasPrefix(f, "malformed/") {
				if ok {
					t.Fatal("malformed fixture matches schema")
				}
				return
			}
			if !ok {
				t.Fatalf("fixture does not match schema: %v", errs)
			}
			// The Go type must serialize to the same contract.
			if ok, errs := matchSchema(t, "policy-input.json", roundTrip(t, readFixture(t, strings.TrimSuffix(f, "/input.json")))); !ok {
				t.Fatalf("Go Input does not match schema: %v", errs)
			}
		})
	}
}

func TestDecisionsMatchDecisionSchema(t *testing.T) {
	e := load(t, policies.Bundle)
	for _, tc := range []struct {
		fixture string
		ep      policy.Entrypoint
	}{
		{"allow/request/github_read", policy.EntrypointRequest},
		{"deny/request/terraform_protected", policy.EntrypointRequest},
		{"allow/emergency/admin_one_hour", policy.EntrypointEmergency},
		{"allow/admin/revoke_broker_owned", policy.EntrypointAdmin},
		{"allow/approval/approver_in_group", policy.EntrypointApproval},
		{"allow/provision/github_read", policy.EntrypointProvision},
	} {
		d := e.Evaluate(context.Background(), tc.ep, readFixture(t, tc.fixture))
		out := map[string]any{
			"allow": d.Allow, "requires_approval": d.RequiresApproval, "required_approvers": d.RequiredApprovers,
			"max_duration_seconds": d.MaxDurationSeconds, "constraints": d.Constraints, "reasons": d.Reasons,
		}
		if ok, errs := matchSchema(t, "policy-decision.json", roundTrip(t, out)); !ok {
			t.Errorf("%s: decision does not match schema: %v", tc.fixture, errs)
		}
	}
	if ok, _ := matchSchema(t, "policy-decision.json", map[string]any{"allow": true}); ok {
		t.Error("incomplete decision matches schema")
	}
}
