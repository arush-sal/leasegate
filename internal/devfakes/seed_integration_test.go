//go:build integration

package devfakes_test

import (
	"context"
	"testing"

	"github.com/arush-sal/leasegate/internal/devfakes"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers/eks"
)

// Seed twice (a worker restart) on one database: identities under Dex's
// subjects, approved scopes, discovery, selections and mappings, no errors.
func TestSeedIsIdempotent(t *testing.T) {
	ctx := context.Background()
	e := jobstest.New(t, "")
	const issuer = "http://127.0.0.1:5556/dex"
	for range 2 {
		f, err := devfakes.Start()
		if err != nil {
			t.Fatal(err)
		}
		w := e.Worker(jobstest.Fast)
		f.Register(w.Providers, e.Q)
		if err := f.Seed(ctx, e.Pool, w, issuer); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	alice := devfakes.DexSubject(devfakes.Users[0].DexUserID, "local")
	if n := e.Count(`SELECT count(*) FROM identity_mappings m JOIN identities i ON i.id = m.identity_id
		WHERE i.issuer = $1 AND i.subject = $2 AND m.status = 'active'`, issuer, alice); n != 4 {
		t.Fatalf("alice has %d active mappings, want aws, github, slack and jira", n)
	}
	if n := e.Count(`SELECT count(*) FROM approved_provider_scopes WHERE status = 'approved' AND provider IN ('aws', 'eks', 'github')`); n != 4 {
		t.Fatalf("%d approved scopes", n)
	}
	for key, protected := range map[string]bool{
		"aws/" + devfakes.Account + "/iam/policy/arn:aws:iam::" + devfakes.Account + ":policy/DevReadOnly":    false,
		"aws/" + devfakes.Account + "/iam/policy/arn:aws:iam::" + devfakes.Account + ":policy/ProdBreakGlass": true,
		"aws/" + devfakes.Account + "/iam/role/TerraformAdmin":                                                true,
		eks.ClusterKey(devfakes.Account, devfakes.Region, devfakes.Cluster):                                   false,
		eks.ClusterKey(devfakes.Account, devfakes.Region, devfakes.ProdCluster):                               true,
	} {
		if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key = $1 AND admin_selection = 'MANAGEABLE' AND tag_protected = $2`, key, protected); n != 1 {
			t.Errorf("%s: want selected with tag_protected=%v", key, protected)
		}
	}
	if n := e.Count(`SELECT count(*) FROM protected_resources WHERE key LIKE 'github/%' AND tag_protected`); n != 1 {
		t.Errorf("%d protected github repos, want infra only", n)
	}
	if n := e.Count(`SELECT count(*) FROM resources WHERE provider = 'github' AND metadata->>'idp_synced' = 'true'`); n != 1 {
		t.Errorf("%d IdP-synced teams", n)
	}
}
