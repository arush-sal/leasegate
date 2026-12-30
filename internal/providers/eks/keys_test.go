package eks_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers/eks"
)

const (
	acct    = "111122223333"
	cluster = "aws/" + acct + "/eks/us-east-1/prod"
	user    = "arn:aws:iam::" + acct + ":user/eng/alice"
	view    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
	entry   = cluster + "/entry/" + user
	assoc   = entry + "/assoc/" + view
)

func TestKeysRoundTrip(t *testing.T) {
	e, err := eks.ParseEdgeKey(assoc)
	if err != nil {
		t.Fatal(err)
	}
	want := eks.Edge{Account: acct, Region: "us-east-1", Cluster: "prod", PrincipalARN: user, PolicyARN: view}
	if e != want || e.Key() != assoc || e.EntryKey() != entry || e.ClusterKey() != cluster {
		t.Fatalf("got %+v", e)
	}
	if got := e.ParentKeys(); !slices.Equal(got, []string{cluster, "aws/" + acct + "/iam/user/alice"}) {
		t.Fatalf("parents %v", got)
	}
	if p, ok := eks.DeriveParents(assoc); !ok || !slices.Equal(p, e.ParentKeys()) {
		t.Fatalf("derive %v %v", p, ok)
	}
	en, err := eks.ParseEntryKey(entry)
	if err != nil || en.PrincipalARN != user || en.PolicyARN != "" {
		t.Fatalf("entry %+v %v", en, err)
	}
	if a, r, c, err := eks.ParseClusterKey(cluster); err != nil || a != acct || r != "us-east-1" || c != "prod" {
		t.Fatalf("cluster %s %s %s %v", a, r, c, err)
	}
}

func TestKeysRejected(t *testing.T) {
	for _, k := range []string{
		"", cluster, entry, entry + "/assoc/",
		cluster + "/entry/arn:aws:iam::" + acct + ":role/node/assoc/" + view,                              // roles (node/system principals) never requestable
		cluster + "/entry/arn:aws:iam::999988887777:user/alice/assoc/" + view,                             // principal in another account
		cluster + "/entry/" + user + "/assoc/arn:aws:iam::aws:policy/AdministratorAccess",                 // IAM, not EKS, policy
		cluster + "/entry/arn:aws:iam::" + acct + ":user/x/assoc/y/alice/assoc/" + view,                   // ambiguous principal path
		"aws/" + acct + "/eks/US-EAST-1/prod/entry/" + user + "/assoc/" + view,                            // bad region
		"aws/" + acct + "/iam/us-east-1/prod/entry/" + user + "/assoc/" + view,                            // not eks
		"aws/" + acct + "/eks/us-east-1/-bad/entry/" + user + "/assoc/" + view,                            // bad cluster name
		"aws/" + acct + "/eks/us-east-1/prod/entries/" + user + "/assoc/" + view,                          // bad segment
		"aws/" + acct + "/eks/us-east-1/prod/entry/arn:aws-cn:iam::" + acct + ":user/alice/assoc/" + view, // other partition
	} {
		if _, err := eks.ParseEdgeKey(k); !errors.Is(err, eks.ErrInvalidKey) {
			t.Errorf("ParseEdgeKey(%q) = %v", k, err)
		}
		if _, ok := eks.DeriveParents(k); ok {
			t.Errorf("DeriveParents(%q) ok", k)
		}
	}
	if _, err := eks.ParseEntryKey(assoc); err == nil {
		t.Error("association key parsed as entry key")
	}
}

func ent(perm string, ns ...string) domain.Entitlement {
	e := domain.Entitlement{Kind: eks.KindAccessPolicy, Permission: perm}
	if ns != nil {
		e.EKS = &domain.EKSEntitlement{Namespaces: ns}
	}
	return e
}

func TestScopeOf(t *testing.T) {
	s, err := eks.ScopeOf(ent(eks.PermNamespace, "b", "a"))
	if err != nil || !s.Equal(eks.Scope{Type: eks.ScopeNamespace, Namespaces: []string{"a", "b"}}) {
		t.Fatalf("got %+v %v", s, err)
	}
	if c, err := eks.ScopeOf(ent(eks.PermCluster)); err != nil || c.Type != eks.ScopeCluster || c.Equal(s) {
		t.Fatalf("cluster %+v %v", c, err)
	}
	for name, e := range map[string]domain.Entitlement{
		"cluster with namespaces": ent(eks.PermCluster, "a"),
		"namespace without any":   ent(eks.PermNamespace),
		"duplicate namespace":     ent(eks.PermNamespace, "a", "a"),
		"wildcard (K11)":          ent(eks.PermNamespace, "dev-*"),
		"bad type":                ent("admin"),
		"wrong kind":              {Kind: "iam_user_policy", Permission: eks.PermCluster},
		"iam detail":              {Kind: eks.KindAccessPolicy, Permission: eks.PermCluster, IAM: &domain.IAMEntitlement{}},
	} {
		if _, err := eks.ScopeOf(e); !errors.Is(err, eks.ErrInvalidScope) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClusterConfig(t *testing.T) {
	c := eks.ClusterConfig{AllowedPolicyARNs: []string{view}, AllowedNamespaces: []string{"dev", "qa"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	ns, _ := eks.ScopeOf(ent(eks.PermNamespace, "qa", "dev"))
	cl, _ := eks.ScopeOf(ent(eks.PermCluster))
	other, _ := eks.ScopeOf(ent(eks.PermNamespace, "dev", "prod"))
	switch {
	case !c.Allows(view, ns):
		t.Error("allowlisted namespaces denied")
	case c.Allows(view, cl):
		t.Error("cluster scope allowed without allow_cluster_scope")
	case c.Allows(view, other):
		t.Error("non-allowlisted namespace allowed")
	case c.Allows("arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", ns):
		t.Error("non-allowlisted policy allowed")
	}
	for _, bad := range []eks.ClusterConfig{
		{},
		{AllowedPolicyARNs: []string{view}},
		{AllowedPolicyARNs: []string{"arn:aws:iam::aws:policy/X"}, AllowClusterScope: true},
		{AllowedPolicyARNs: []string{view}, AllowedNamespaces: []string{"Dev"}},
	} {
		if err := bad.Validate(); !errors.Is(err, eks.ErrInvalidScope) {
			t.Errorf("Validate(%+v) = %v", bad, err)
		}
	}
	if !eks.AccessEntriesSupported(eks.AuthModeAPI) || !eks.AccessEntriesSupported(eks.AuthModeAPIAndConfig) ||
		eks.AccessEntriesSupported(eks.AuthModeConfigMapOnly) || eks.AccessEntriesSupported("") {
		t.Error("AccessEntriesSupported")
	}
}

func TestClusterScopePolicyARNs(t *testing.T) {
	const view, edit = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"
	cl, ns := eks.Scope{Type: eks.ScopeCluster}, eks.Scope{Type: eks.ScopeNamespace, Namespaces: []string{"dev"}}
	c := eks.ClusterConfig{AllowedPolicyARNs: []string{view, edit}, AllowedNamespaces: []string{"dev"}, ClusterScopePolicyARNs: []string{view}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.Allows(view, cl) || c.Allows(edit, cl) || !c.Allows(edit, ns) {
		t.Error("cluster scope must be limited to cluster_scope_policy_arns; namespaces unaffected")
	}
	// The list alone is enough: no namespaces and no allow_cluster_scope.
	if err := (eks.ClusterConfig{AllowedPolicyARNs: []string{view}, ClusterScopePolicyARNs: []string{view}}).Validate(); err != nil {
		t.Error(err)
	}
	// No list: allow_cluster_scope keeps meaning every allowed policy.
	all := eks.ClusterConfig{AllowedPolicyARNs: []string{view, edit}, AllowClusterScope: true}
	if !all.Allows(edit, cl) {
		t.Error("allow_cluster_scope without a list must allow every allowed policy")
	}
	for name, bad := range map[string]eks.ClusterConfig{
		"not allowed":  {AllowedPolicyARNs: []string{view}, ClusterScopePolicyARNs: []string{edit}},
		"duplicate":    {AllowedPolicyARNs: []string{view}, ClusterScopePolicyARNs: []string{view, view}},
		"with boolean": {AllowedPolicyARNs: []string{view}, AllowClusterScope: true, ClusterScopePolicyARNs: []string{view}},
	} {
		if err := bad.Validate(); !errors.Is(err, eks.ErrInvalidScope) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
