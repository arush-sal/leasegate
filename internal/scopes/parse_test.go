package scopes

import (
	"os"
	"strings"
	"testing"
)

func TestParseExample(t *testing.T) {
	raw, err := os.ReadFile("testdata/scopes.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	specs, sum, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 3 || len(sum) != 64 {
		t.Fatalf("specs=%d sum=%q", len(specs), sum)
	}
	if specs[1].EKS == nil || specs[1].EKS.AllowedNamespaces[1] != "qa" || specs[2].GitHub == nil {
		t.Fatalf("%+v", specs)
	}
}

func TestParseRejects(t *testing.T) {
	const aws = "- provider: aws\n  scope_key: \"111122223333\"\n  protect_tag_key: k\n  protect_tag_value: v\n"
	for name, c := range map[string]struct{ in, want string }{
		"unknown field":  {aws + "  bogus: 1\n", "bogus"},
		"not a list":     {"scopes: []\n", ""},
		"bad provider":   {"- provider: mock\n  scope_key: x\n  protect_tag_key: k\n  protect_tag_value: v\n", "only provider"},
		"bad account":    {"- provider: aws\n  scope_key: abc\n  protect_tag_key: k\n  protect_tag_value: v\n", "12-digit"},
		"no tag":         {"- provider: aws\n  scope_key: \"111122223333\"\n", "protect_tag_key"},
		"eks no config":  {"- provider: eks\n  scope_key: aws/111122223333/eks/us-east-1/p\n  protect_tag_key: k\n  protect_tag_value: v\n", "allowlist required"},
		"eks bad key":    {"- provider: eks\n  scope_key: nope\n  protect_tag_key: k\n  protect_tag_value: v\n  eks: {allow_cluster_scope: true, allowed_policy_arns: [x]}\n", "cluster key"},
		"github no inst": {"- provider: github\n  scope_key: github/987654\n  protect_tag_key: k\n  protect_tag_value: v\n  github: {allowed_permissions: [read]}\n", "installation_id"},
		"duplicate":      {aws + aws, "duplicate"},
		"old override":   {aws + "  allow_terraform_tag_as_protect: true\n", "allow_terraform_tag_as_protect"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Parse([]byte(c.in))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err=%v want %q", err, c.want)
			}
		})
	}
}

func TestProtectedByDesignParses(t *testing.T) {
	specs, _, err := Parse([]byte("- provider: aws\n  scope_key: \"111122223333\"\n  protect_tag_key: k\n  protect_tag_value: v\n  protected_by_design: true\n"))
	if err != nil || !specs[0].ProtectedByDesign {
		t.Fatalf("%v %+v", err, specs)
	}
}

func TestRootSelectionParses(t *testing.T) {
	const eksEntry = "- provider: eks\n  scope_key: aws/111122223333/eks/us-east-1/p\n  protect_tag_key: k\n  protect_tag_value: v\n  eks: {allow_cluster_scope: true, allowed_policy_arns: [arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy]}\n"
	const aws = "- provider: aws\n  scope_key: \"111122223333\"\n  protect_tag_key: k\n  protect_tag_value: v\n"
	for _, in := range []string{aws + "  root_selection: manageable\n", aws + "  root_selection: excluded\n", eksEntry + "  root_selection: manageable\n"} {
		specs, _, err := Parse([]byte(in))
		if err != nil || specs[0].RootSelection == "" {
			t.Fatalf("%v %+v", err, specs)
		}
	}
	if specs, _, err := Parse([]byte(aws)); err != nil || specs[0].RootSelection != "" {
		t.Fatalf("omitted: %v %+v", err, specs)
	}
	for in, want := range map[string]string{
		aws + "  root_selection: MANAGEABLE\n": "root_selection",
		aws + "  root_selection: yes\n":        "root_selection",
		"- provider: github\n  scope_key: github/987654\n  installation_id: \"1\"\n  protect_tag_key: k\n  protect_tag_value: v\n  github: {allowed_permissions: [read]}\n  root_selection: manageable\n": "only for provider aws and eks",
	} {
		if _, _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err=%v want %q", in, err, want)
		}
	}
}
