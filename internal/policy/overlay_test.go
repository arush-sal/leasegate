package policy_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

// devApprovers is the approver group the dev and test deployments configure
// through the policy data overlay; the embedded bundle names none.
var devApprovers = policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}

// bundled loads the embedded bundle with the dev approver overlay.
func bundled(t *testing.T) *policy.Engine {
	t.Helper()
	e, err := policy.Load(context.Background(), policies.Bundle, evalTimeout, policy.WithData(devApprovers))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return e
}

func TestParseOverlay(t *testing.T) {
	const yamlDoc = `
approver_groups: ["group:approvers@example.com", "user:sub-1"]
approver_groups_by_provider:
  aws: ["group:aws-approvers@example.com"]
approver_groups_by_scope:
  "111122223333": ["group:acct@example.com"]
  aws/111122223333/eks/<region>/prod-cluster: ["group:prod@example.com"]
approver_groups_by_catalog:
  read-logs: ["group:logs@example.com"]
`
	o, err := policy.ParseOverlay([]byte(yamlDoc))
	if err != nil {
		t.Fatal(err)
	}
	want := policy.Overlay{
		ApproverGroups:           []string{"group:approvers@example.com", "user:sub-1"},
		ApproverGroupsByProvider: map[string][]string{"aws": {"group:aws-approvers@example.com"}},
		ApproverGroupsByScope: map[string][]string{"111122223333": {"group:acct@example.com"},
			"aws/111122223333/eks/<region>/prod-cluster": {"group:prod@example.com"}},
		ApproverGroupsByCatalog: map[string][]string{"read-logs": {"group:logs@example.com"}},
	}
	if fmt.Sprintf("%+v", o) != fmt.Sprintf("%+v", want) {
		t.Fatalf("got %+v\nwant %+v", o, want)
	}
	// JSON is YAML: the same document as JSON parses the same.
	j, err := policy.ParseOverlay([]byte(`{"approver_groups": ["group:approvers@example.com"]}`))
	if err != nil || !slices.Equal(j.ApproverGroups, []string{"group:approvers@example.com"}) {
		t.Fatalf("json: %+v %v", j, err)
	}
	for _, empty := range []string{"", "# nothing\n", "{}"} {
		if o, err := policy.ParseOverlay([]byte(empty)); err != nil || !o.IsZero() {
			t.Errorf("%q: %+v %v", empty, o, err)
		}
	}
}

func TestParseOverlayRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"unknown field":            `approver_group: "group:a@example.com"`,
		"not a list":               `approver_groups: "group:a@example.com"`,
		"bad prefix":               `approver_groups: ["a@example.com"]`,
		"blank member":             `approver_groups: ["group:"]`,
		"whitespace member":        `approver_groups: ["group:a b@example.com"]`,
		"duplicate member":         `approver_groups: ["group:a@example.com", "group:a@example.com"]`,
		"empty provider rule":      `approver_groups_by_provider: {aws: []}`,
		"empty scope rule":         `approver_groups_by_scope: {"111122223333": []}`,
		"empty catalog rule":       `approver_groups_by_catalog: {read-logs: []}`,
		"null provider rule":       `approver_groups_by_provider: {aws: null}`,
		"unknown provider rule":    `approver_groups_by_provider: {gcp: ["group:a@example.com"]}`,
		"blank scope key":          `approver_groups_by_scope: {"": ["group:a@example.com"]}`,
		"blank catalog id":         `approver_groups_by_catalog: {"": ["group:a@example.com"]}`,
		"duplicate key":            "approver_groups: []\napprover_groups: []\n",
		"limits not supported yet": `max_duration_seconds: {aws: 3600}`,
		"top-level list":           `["group:a@example.com"]`,
		"approvers as object":      `approver_groups: {a: b}`,
		"unknown top-level number": `limits: 1`,
	} {
		if _, err := policy.ParseOverlay([]byte(doc)); err == nil {
			t.Errorf("%s: accepted %q", name, doc)
		}
	}
}

func TestLoadOverlayFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy-data.yaml")
	if err := os.WriteFile(p, []byte("approver_groups: [\"group:a@example.com\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := policy.LoadOverlayFile(p)
	if err != nil || !slices.Equal(o.ApproverGroups, []string{"group:a@example.com"}) {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := policy.LoadOverlayFile(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("missing file accepted")
	}
	if o, err := policy.LoadOverlayFile(""); err != nil || !o.IsZero() {
		t.Fatalf("empty path: %+v %v", o, err)
	}
}

func TestLoadOverlayRejectsInvalid(t *testing.T) {
	for name, o := range map[string]policy.Overlay{
		"empty specific rule":  {ApproverGroupsByScope: map[string][]string{"111122223333": {}}},
		"bad approver in load": {ApproverGroups: []string{"approvers@example.com"}},
	} {
		if _, err := policy.Load(context.Background(), policies.Bundle, evalTimeout, policy.WithData(o)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestOverlayApproverPrecedence(t *testing.T) {
	ctx := context.Background()
	o := policy.Overlay{
		ApproverGroups:           []string{"group:global@example.com"},
		ApproverGroupsByProvider: map[string][]string{"aws": {"group:aws@example.com"}},
		ApproverGroupsByScope:    map[string][]string{"111122223333": {"group:acct@example.com"}},
		ApproverGroupsByCatalog:  map[string][]string{"read-logs": {"group:catalog@example.com"}},
	}
	e, err := policy.Load(ctx, policies.Bundle, evalTimeout, policy.WithData(o))
	if err != nil {
		t.Fatal(err)
	}
	in := readFixture(t, "allow/request/aws_user_policy")
	for _, c := range []struct {
		scope, catalog string
		want           string
	}{{"", "", "group:aws@example.com"}, {"111122223333", "", "group:acct@example.com"},
		{"111122223333", "read-logs", "group:catalog@example.com"}, {"999988887777", "other", "group:aws@example.com"}} {
		in.Resource.ScopeKey, in.Resource.CatalogID = c.scope, c.catalog
		if d := e.Evaluate(ctx, policy.EntrypointRequest, in); !d.Allow || !slices.Equal(d.RequiredApprovers, []string{c.want}) {
			t.Errorf("%+v: %+v", c, d)
		}
	}
	gh := readFixture(t, "allow/request/github_read")
	if d := e.Evaluate(ctx, policy.EntrypointRequest, gh); !slices.Equal(d.RequiredApprovers, []string{"group:global@example.com"}) {
		t.Errorf("global: %+v", d)
	}
}

func TestNoApproverGroupDenies(t *testing.T) {
	e := load(t, policies.Bundle)
	d := e.Evaluate(context.Background(), policy.EntrypointRequest, readFixture(t, "allow/request/github_read"))
	if d.Allow || d.Code != policy.CodeDeny || !slices.Equal(d.Reasons, []string{"no approver group configured"}) {
		t.Fatalf("%+v", d)
	}
}

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func TestEffectiveDigest(t *testing.T) {
	ctx := context.Background()
	bundle, err := policy.Digest(policies.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	plain := load(t, policies.Bundle)
	if plain.Digest() != bundle || plain.BundleDigest() != bundle {
		t.Fatalf("no overlay: %s %s, want %s", plain.Digest(), plain.BundleDigest(), bundle)
	}
	e := bundled(t)
	if e.BundleDigest() != bundle || e.Digest() == bundle || !digestRe.MatchString(e.Digest()) {
		t.Fatalf("overlay: effective %s bundle %s", e.Digest(), e.BundleDigest())
	}
	canonical, err := devApprovers.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(bundle+"\n"+string(canonical)))); e.Digest() != want {
		t.Fatalf("effective %s, want %s", e.Digest(), want)
	}
	if string(canonical) != `{"approver_groups":["group:platform-approvers@example.com"]}` {
		t.Fatalf("canonical = %s", canonical)
	}
	// Decisions carry the effective digest.
	if d := e.Evaluate(ctx, policy.EntrypointRequest, readFixture(t, "allow/request/github_read")); d.PolicyRevision != e.Digest() {
		t.Fatalf("decision revision %s", d.PolicyRevision)
	}
	// Canonical bytes do not depend on map order or YAML formatting.
	a, _ := policy.ParseOverlay([]byte("approver_groups_by_scope: {b: [\"group:b@x\"], a: [\"group:a@x\"]}\napprover_groups: [\"group:g@x\"]"))
	b, _ := policy.ParseOverlay([]byte(`{"approver_groups_by_scope":{"a":["group:a@x"],"b":["group:b@x"]},"approver_groups":["group:g@x"]}`))
	ca, _ := a.Canonical()
	cb, _ := b.Canonical()
	if string(ca) != string(cb) || !strings.HasPrefix(string(ca), `{"approver_groups":["group:g@x"],"approver_groups_by_scope":{"a":`) {
		t.Fatalf("canonical differs: %s vs %s", ca, cb)
	}
}

func TestOverlayGroups(t *testing.T) {
	o := policy.Overlay{
		ApproverGroups:           []string{"group:Global@example.com", "user:sub-1"},
		ApproverGroupsByProvider: map[string][]string{"aws": {"group:aws@example.com", "group:global@example.com"}},
		ApproverGroupsByScope:    map[string][]string{"s": {"group:scope@example.com"}},
		ApproverGroupsByCatalog:  map[string][]string{"c": {"user:sub-2", "group:cat@example.com"}},
	}
	if got, want := o.Groups(), []string{"aws@example.com", "cat@example.com", "global@example.com", "scope@example.com"}; !slices.Equal(got, want) {
		t.Fatalf("groups = %v, want %v", got, want)
	}
	// Every overlay group must be an approver group, or its members never get the approver role.
	if got := policy.UnconfiguredGroups(o, []string{"global@example.com", "group:AWS@example.com", "cat@example.com"}); !slices.Equal(got, []string{"scope@example.com"}) {
		t.Fatalf("unconfigured = %v", got)
	}
	if got := policy.UnconfiguredGroups(o, nil); len(got) != 4 {
		t.Fatalf("unconfigured with no approver groups = %v", got)
	}
}

func TestScopeKeyOf(t *testing.T) {
	for _, c := range []struct{ provider, edge, want string }{
		{"aws", "aws/111122223333/iam/user-policy/alice/arn:aws:iam::111122223333:policy/ReadLogs", "111122223333"},
		{"eks", "aws/111122223333/eks/us-east-1/prod/entry/arn:aws:iam::111122223333:user/alice/assoc/arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy",
			"aws/111122223333/eks/us-east-1/prod"},
		{"github", "github/1234/repo/5678/collab/42", "github/1234"},
		{"mock", "mock/x/y", ""},
		{"aws", "not-a-key", ""},
		{"eks", "aws/111122223333/iam/user-policy/alice/arn:aws:iam::111122223333:policy/ReadLogs", ""},
	} {
		if got := policy.ScopeKeyOf(c.provider, c.edge); got != c.want {
			t.Errorf("%s %s = %q, want %q", c.provider, c.edge, got, c.want)
		}
	}
}

// Authorize derives the scope key from the edge and passes the caller's catalog id.
func TestAuthorizeResolvesScopeAndCatalogApprovers(t *testing.T) {
	ctx := context.Background()
	e, err := policy.Load(ctx, policies.Bundle, evalTimeout, policy.WithData(policy.Overlay{
		ApproverGroups:          []string{"group:global@example.com"},
		ApproverGroupsByScope:   map[string][]string{"github/1234": {"group:org@example.com"}},
		ApproverGroupsByCatalog: map[string][]string{"repo-read": {"group:cat@example.com"}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	a := authorizer(t, e, safeStore())
	d, err := a.Authorize(ctx, requester, githubRead())
	if err != nil || !slices.Equal(d.RequiredApprovers, []string{"group:org@example.com"}) || d.Input.Resource.ScopeKey != "github/1234" {
		t.Fatalf("scope: %+v %v", d.RequiredApprovers, err)
	}
	req := githubRead()
	req.CatalogID = "repo-read"
	if d, err := a.Authorize(ctx, requester, req); err != nil || !slices.Equal(d.RequiredApprovers, []string{"group:cat@example.com"}) {
		t.Fatalf("catalog: %+v %v", d.RequiredApprovers, err)
	}
}

// Group names are compared lowercased everywhere else, so a mixed-case overlay group could never match an approver.
func TestParseOverlayRejectsMixedCaseGroup(t *testing.T) {
	if _, err := policy.ParseOverlay([]byte(`approver_groups: ["group:Approvers@Example.com"]`)); err == nil {
		t.Fatal("mixed-case group accepted")
	}
}

func TestParseOverlayUserEmails(t *testing.T) {
	if _, err := policy.ParseOverlay([]byte(`approver_groups: ["user:Approver@Example.com"]`)); err == nil {
		t.Fatal("mixed-case user email accepted")
	}
	o, err := policy.ParseOverlay([]byte(`approver_groups: ["user:approver@example.com", "user:1077", "group:a@example.com"]
approver_groups_by_scope: {"111122223333": ["user:lead@example.com"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.UnconfiguredUsers(o, []string{"Approver@example.com"}); len(got) != 1 || got[0] != "lead@example.com" {
		t.Fatalf("UnconfiguredUsers = %q (sub principals are not emails and are not checked)", got)
	}
	if !o.HasGroups() || (policy.Overlay{ApproverGroups: []string{"user:a@example.com"}}).HasGroups() {
		t.Fatal("HasGroups")
	}
}
