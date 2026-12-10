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
		"managed-by":     {strings.Replace(aws, "key: k", "key: Managed-By", 1), "freshProtected"},
		"managed-by ci":  {strings.Replace(aws, "key: k", "key: managed-BY", 1), "allow_terraform_tag_as_protect"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Parse([]byte(c.in))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err=%v want %q", err, c.want)
			}
		})
	}
}

func TestManagedByOverride(t *testing.T) {
	in := "- provider: aws\n  scope_key: \"111122223333\"\n  protect_tag_key: Managed-By\n  protect_tag_value: terraform\n  allow_terraform_tag_as_protect: true\n"
	if _, _, err := Parse([]byte(in)); err != nil {
		t.Fatal(err)
	}
}
