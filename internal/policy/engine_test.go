package policy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

const evalTimeout = 2 * time.Second

func load(t *testing.T, fsys fs.FS) *policy.Engine {
	t.Helper()
	e, err := policy.Load(context.Background(), fsys, evalTimeout)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return e
}

// schemaFile declares the input schema version the test bundles accept.
var schemaFile = &fstest.MapFile{Data: []byte("package leasegate.lib\n\ninput_schema_version := \"" + policy.SchemaVersion + "\"\n")}

// bundle builds a test bundle whose entrypoints all use decision.
func bundle(decision string) fstest.MapFS {
	m := fstest.MapFS{"leasegate/lib/schema.rego": schemaFile}
	for _, pkg := range []string{"request", "emergency", "admin", "approval", "provision", "configuration"} {
		m["leasegate/"+pkg+"/p.rego"] = &fstest.MapFile{Data: []byte("package leasegate." + pkg + "\n\n" + decision + "\n")}
	}
	return m
}

const allowAll = `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 86400, "constraints": {}, "reasons": ["allow-all"]}`

func TestDigestMatchesShellAlgorithm(t *testing.T) {
	// Expected value from scripts/policy-digest.sh's pipeline run in the FS root:
	//   find a a.json b -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
	fsys := fstest.MapFS{
		"b/x.rego": {Data: []byte("package b\n")},
		"a.json":   {Data: []byte("{}\n")},
		"a/z.rego": {Data: []byte("z")},
	}
	got, err := policy.Digest(fsys)
	if err != nil {
		t.Fatal(err)
	}
	const want = "sha256:fb53f3dd5c80c072e3769775a8a631823f3d2f68511cbabe0332fa4f24d7b45b"
	if got != want {
		t.Fatalf("digest = %s, want %s", got, want)
	}
	fsys["a/z.rego"] = &fstest.MapFile{Data: []byte("y")}
	if changed, _ := policy.Digest(fsys); changed == want {
		t.Fatal("digest did not change with content")
	}
}

func TestDigestRejectsNewlineInPath(t *testing.T) {
	if _, err := policy.Digest(fstest.MapFS{"a\nb.rego": {Data: []byte("x")}}); err == nil {
		t.Fatal("newline path accepted")
	}
}

// The release script and the binary must agree byte for byte on the real bundle,
// including files embed would skip without all: (names starting with . or _).
func TestDigestMatchesReleaseScript(t *testing.T) {
	out, err := exec.Command("../../scripts/policy-digest.sh").Output()
	if err != nil {
		t.Fatalf("policy-digest.sh: %v", err)
	}
	want, err := policy.Digest(policies.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("script digest %s != embedded bundle digest %s", got, want)
	}
	disk, err := policy.Digest(os.DirFS("../../policies"))
	if err != nil {
		t.Fatal(err)
	}
	if disk == want {
		t.Fatal("test setup: policies/ on disk should include tests and fixtures, so differ from the bundle")
	}
}

func TestLoadEmbeddedBundle(t *testing.T) {
	e := load(t, policies.Bundle)
	want, err := policy.Digest(policies.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if e.Digest() != want || !strings.HasPrefix(want, "sha256:") {
		t.Fatalf("engine digest %q, want %q", e.Digest(), want)
	}
	t.Logf("embedded bundle digest: %s", want)
}

func TestLoadRejectsInvalidBundles(t *testing.T) {
	tests := map[string]fs.FS{
		"syntax error":        fstest.MapFS{"leasegate/request/p.rego": {Data: []byte("package leasegate.request\n\ndecision := {\n")}},
		"strict compile":      bundle("import data.unused\n" + allowAll),
		"missing entrypoints": fstest.MapFS{"leasegate/request/p.rego": {Data: []byte("package leasegate.request\n\n" + allowAll + "\n")}},
		"empty bundle":        fstest.MapFS{},
		"bad data json":       mergeFS(bundle(allowAll), fstest.MapFS{"data/limits.json": {Data: []byte("{")}}),
	}
	for name, fsys := range tests {
		t.Run(name, func(t *testing.T) {
			e, err := policy.Load(context.Background(), fsys, evalTimeout)
			if err == nil {
				t.Fatal("invalid bundle loaded")
			}
			t.Log(err)
			// A failed load leaves a nil engine, which must deny, not panic.
			d := e.Evaluate(context.Background(), policy.EntrypointRequest, policy.Input{})
			if d.Allow || d.Code != policy.CodePolicyError || !errors.Is(d.Err, policy.ErrPolicyError) {
				t.Fatalf("nil engine decision = %+v", d)
			}
		})
	}
	if _, err := policy.Load(context.Background(), bundle(allowAll), 0); err == nil {
		t.Fatal("zero timeout accepted")
	}
}

// The API and worker reject a bundle written for another input schema (spec 7.4).
func TestLoadRejectsSchemaMismatch(t *testing.T) {
	for name, lib := range map[string]*fstest.MapFile{
		"older schema":   {Data: []byte("package leasegate.lib\n\ninput_schema_version := \"1\"\n")},
		"number":         {Data: []byte("package leasegate.lib\n\ninput_schema_version := 2\n")},
		"no declaration": {Data: []byte("package leasegate.lib\n\nother := 1\n")},
	} {
		t.Run(name, func(t *testing.T) {
			b := bundle(allowAll)
			b["leasegate/lib/schema.rego"] = lib
			if _, err := policy.Load(context.Background(), b, evalTimeout); err == nil || !strings.Contains(err.Error(), "schema") {
				t.Fatalf("mismatched schema loaded: %v", err)
			}
		})
	}
}

func mergeFS(a, b fstest.MapFS) fstest.MapFS {
	for k, v := range b {
		a[k] = v
	}
	return a
}

func TestEvaluatePolicyErrors(t *testing.T) {
	tests := map[string]string{
		"undefined result":           `decision := {"allow": true} if { input.never_set }`,
		"wrong type":                 `decision := "allow"`,
		"allow not bool":             `decision := {"allow": "true", "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {}, "reasons": []}`,
		"set instead of object":      `decision contains "allow"`,
		"unknown field":              `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {}, "reasons": [], "admin_override": true}`,
		"miscased key":               `decision := {"Allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {}, "reasons": []}`,
		"miscased constraint key":    `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {"Allowed_GitHub_Permissions": ["admin"]}, "reasons": []}`,
		"unknown constraint":         `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {"bypass_tf": true}, "reasons": []}`,
		"missing reasons":            `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {}}`,
		"null approvers":             `decision := {"allow": true, "requires_approval": false, "required_approvers": null, "max_duration_seconds": 1, "constraints": {}, "reasons": []}`,
		"unknown permission enum":    `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {"allowed_github_permissions": ["superuser"]}, "reasons": []}`,
		"bad approver format":        `decision := {"allow": true, "requires_approval": true, "required_approvers": ["everyone"], "max_duration_seconds": 1, "constraints": {}, "reasons": []}`,
		"approval without approvers": `decision := {"allow": true, "requires_approval": true, "required_approvers": [], "max_duration_seconds": 1, "constraints": {}, "reasons": []}`,
		"fractional duration":        `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1.5, "constraints": {}, "reasons": []}`,
		"negative duration":          `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": -1, "constraints": {}, "reasons": []}`,
		"conflicting results": `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {}, "reasons": []} if { true }
decision := {"allow": false, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 0, "constraints": {}, "reasons": []} if { true }`,
		"builtin error": `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": to_number(input.reason), "constraints": {}, "reasons": []}`,
		"timeout": `decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 1, "constraints": {}, "reasons": []} if { not slow }

slow if {
	some i in numbers.range(1, 100000)
	some j in numbers.range(1, 100000)
	i == j + 1000000
}`,
	}
	for name, rule := range tests {
		t.Run(name, func(t *testing.T) {
			e, err := policy.Load(context.Background(), bundle(rule), 100*time.Millisecond)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			d := e.Evaluate(context.Background(), policy.EntrypointRequest, policy.Input{Reason: "not-a-number"})
			if d.Allow || d.Code != policy.CodePolicyError || !errors.Is(d.Err, policy.ErrPolicyError) {
				t.Fatalf("decision = %+v", d)
			}
			if len(d.Reasons) == 0 || d.ID == "" || d.PolicyRevision != e.Digest() {
				t.Fatalf("policy error not recorded: %+v", d)
			}
			// Without rego.StrictBuiltinErrors this would surface as "undefined decision".
			if name == "builtin error" && !strings.Contains(d.Reasons[0], "eval_builtin_error") {
				t.Fatalf("builtin error not surfaced: %q", d.Reasons[0])
			}
			t.Log(d.Reasons[0])
		})
	}
}

func TestEvaluateCancelledContextDenies(t *testing.T) {
	e := load(t, bundle(allowAll))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d := e.Evaluate(ctx, policy.EntrypointRequest, policy.Input{}); d.Allow || d.Code != policy.CodePolicyError {
		t.Fatalf("cancelled ctx decision = %+v", d)
	}
}

func TestEvaluateUnknownEntrypoint(t *testing.T) {
	e := load(t, bundle(allowAll))
	if d := e.Evaluate(context.Background(), "data.leasegate.other.decision", policy.Input{}); d.Allow || d.Code != policy.CodePolicyError {
		t.Fatalf("unknown entrypoint decision = %+v", d)
	}
}

func TestEvaluateRecordsDecision(t *testing.T) {
	e := load(t, bundle(allowAll))
	a := e.Evaluate(context.Background(), policy.EntrypointRequest, policy.Input{})
	b := e.Evaluate(context.Background(), policy.EntrypointRequest, policy.Input{})
	if !a.Allow || a.Code != policy.CodeAllow || a.Err != nil {
		t.Fatalf("allow-all decision = %+v", a)
	}
	if a.ID == "" || a.ID == b.ID {
		t.Fatalf("decision IDs not unique: %q %q", a.ID, b.ID)
	}
	// policy_decisions.id is a uuid column: the server decision ID must parse as one.
	if _, err := uuid.Parse(a.ID); err != nil {
		t.Fatalf("decision ID %q is not a UUID: %v", a.ID, err)
	}
	if a.PolicyRevision != e.Digest() || a.Entrypoint != policy.EntrypointRequest {
		t.Fatalf("decision not bound to bundle: %+v", a)
	}
}

func TestEvaluateConcurrent(t *testing.T) {
	e := load(t, policies.Bundle)
	in := readFixture(t, "allow/request/github_read")
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if d := e.Evaluate(context.Background(), policy.EntrypointRequest, in); !d.Allow {
				t.Errorf("concurrent decision = %+v", d)
			}
		})
	}
	wg.Wait()
}

var fixtureFS = os.DirFS("../../policies/fixtures")

func readFixture(t *testing.T, dir string) policy.Input {
	t.Helper()
	b, err := fs.ReadFile(fixtureFS, dir+"/input.json")
	if err != nil {
		t.Fatal(err)
	}
	in, err := strictInput(b)
	if err != nil {
		t.Fatalf("%s: %v", dir, err)
	}
	return in
}

func strictInput(b []byte) (policy.Input, error) {
	var in policy.Input
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	err := dec.Decode(&in)
	return in, err
}

// TestFixtures runs the shared Rego fixtures through the embedded bundle.
// allow/deny must decode strictly into policy.Input; malformed must not.
func TestFixtures(t *testing.T) {
	e := load(t, policies.Bundle)
	entrypoints := map[string]policy.Entrypoint{
		"request":       policy.EntrypointRequest,
		"emergency":     policy.EntrypointEmergency,
		"admin":         policy.EntrypointAdmin,
		"approval":      policy.EntrypointApproval,
		"provision":     policy.EntrypointProvision,
		"configuration": policy.EntrypointConfiguration,
	}
	files, err := fs.Glob(fixtureFS, "*/*/*/input.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, f := range files {
		dir := path.Dir(f)
		parts := strings.Split(dir, "/")
		class, ep := parts[0], entrypoints[parts[1]]
		t.Run(dir, func(t *testing.T) {
			b, err := fs.ReadFile(fixtureFS, f)
			if err != nil {
				t.Fatal(err)
			}
			in, err := strictInput(b)
			if class == "malformed" {
				if err == nil {
					t.Fatal("malformed fixture decoded into typed input")
				}
				return
			}
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			d := e.Evaluate(context.Background(), ep, in)
			if d.Allow != (class == "allow") || d.Err != nil {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}
