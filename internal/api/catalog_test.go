package api_test

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/policies"
)

func TestLoadCatalog(t *testing.T) {
	if _, err := api.LoadCatalog(policies.Bundle); err != nil {
		t.Fatalf("embedded catalog: %v", err)
	}
	item := func(target, kind, perm string) string {
		return `{"id":"x","provider":"aws","title":"t","description":"d","target_key":"` + target +
			`","entitlement":{"kind":"` + kind + `","permission":"` + perm + `"}}`
	}
	cat := func(items ...string) fstest.MapFS {
		return fstest.MapFS{"data/catalog.json": {Data: []byte(`{"catalog":{"items":[` + strings.Join(items, ",") + `]}}`)}}
	}
	got, err := api.LoadCatalog(cat(item("aws/111122223333/iam/group/devs", "iam_group_member", "member")))
	if err != nil || len(got) != 1 || got[0].TargetKey != "aws/111122223333/iam/group/devs" {
		t.Fatalf("valid catalog = %+v %v", got, err)
	}
	for name, fsys := range map[string]fstest.MapFS{
		"wrong entitlement": cat(item("aws/111122223333/iam/group/devs", "iam_user_policy", "attach")),
		"user target":       cat(item("aws/111122223333/iam/user/alice", "iam_user_policy", "attach")),
		"not aws":           cat(strings.Replace(item("aws/111122223333/iam/group/devs", "iam_group_member", "member"), `"aws"`, `"mock"`, 1)),
		"duplicate id":      cat(item("aws/111122223333/iam/group/a", "iam_group_member", "member"), item("aws/111122223333/iam/group/b", "iam_group_member", "member")),
		"unknown field":     {"data/catalog.json": {Data: []byte(`{"catalog":{"items":[],"extra":1}}`)}},
		"missing file":      {},
	} {
		if _, err := api.LoadCatalog(fsys); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}
