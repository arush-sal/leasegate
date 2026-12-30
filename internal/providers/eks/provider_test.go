package eks_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awseks "github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/eks/ekfake"
)

const (
	region = "us-east-1"
	alice  = "arn:aws:iam::111122223333:user/alice"
	admin  = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy"
)

var (
	nsEnt      = domain.Entitlement{Kind: eks.KindAccessPolicy, Permission: eks.PermNamespace, EKS: &domain.EKSEntitlement{Namespaces: []string{"team-a"}}}
	clusterEnt = domain.Entitlement{Kind: eks.KindAccessPolicy, Permission: eks.PermCluster}
	nsScope    = types.AccessScope{Type: types.AccessScopeTypeNamespace, Namespaces: []string{"team-a"}}
)

func setup(t *testing.T, mode string) (*ekfake.Fake, *eks.Provider) {
	t.Helper()
	f := ekfake.New(acct, region)
	f.AddCluster("prod", mode, map[string]string{"env": "prod"})
	return f, eks.New(acct, region, f)
}

func edge(policy string) eks.Edge {
	return eks.Edge{Account: acct, Region: region, Cluster: "prod", PrincipalARN: alice, PolicyARN: policy}
}

func target(policy string) providers.Target {
	e := edge(policy)
	return providers.Target{Provider: domain.ProviderEKS, EdgeKey: e.Key(), ResourceKeys: e.ParentKeys(), PrincipalID: "AIDAALICE"}
}

func op(kind providers.OpKind, policy string, ent domain.Entitlement) providers.Operation {
	return providers.Operation{ID: uuid.New(), Kind: kind, Target: target(policy), Entitlement: ent, PrincipalID: "AIDAALICE"}
}

func mustApply(t *testing.T, p *eks.Provider, o providers.Operation, want providers.Outcome) {
	t.Helper()
	res, err := p.Apply(context.Background(), o)
	if err != nil || res.Outcome != want {
		t.Fatalf("Apply = %v, %v; want %s", res.Outcome, err, want)
	}
}

// EKS-002: the adapter can never update an entry, cluster or RBAC.
func TestAPIHasNoUpdate(t *testing.T) {
	ty := reflect.TypeFor[eks.API]()
	for i := range ty.NumMethod() {
		if m := ty.Method(i).Name; strings.HasPrefix(m, "Update") || strings.Contains(m, "Nodegroup") || strings.Contains(m, "Fargate") {
			t.Errorf("eks.API exposes %s", m)
		}
	}
}

// K1: CONFIG_MAP-only clusters have no access entries: every call is permanent.
func TestConfigMapOnlyBlocked(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeConfigMapOnly)
	if _, err := p.Inspect(ctx, target(view)); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("Inspect: %v", err)
	}
	if _, err := p.Apply(ctx, op(providers.OpApply, view, nsEnt)); !errors.Is(err, providers.ErrPermanent) || f.Writes() != 0 {
		t.Fatalf("Apply: %v writes %d", err, f.Writes())
	}
	rs, next, err := p.Discover(ctx, providers.Scope{Provider: domain.ProviderEKS, ScopeKey: eks.ClusterKey(acct, region, "prod")}, "")
	if err != nil || next != "" || len(rs) != 1 || rs[0].Metadata[eks.MetaAuthMode] != eks.AuthModeConfigMapOnly {
		t.Fatalf("Discover %+v %q %v", rs, next, err)
	}
}

// Broker-created entry: STANDARD, no groups/username, tagged with creation
// evidence; exact scope association; readback; revoke; cleanup.
func TestLifecycleCreatesAndCleansEntry(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeAPI)
	o := op(providers.OpApply, view, nsEnt)
	if obs, err := p.Inspect(ctx, o.Target); err != nil || obs.Present {
		t.Fatalf("Inspect %+v %v", obs, err)
	}
	mustApply(t, p, o, providers.OutcomeApplied)
	e := f.Entry("prod", alice)
	if e == nil || e.Type != eks.EntryTypeStandard || e.Username != "" || len(e.Groups) != 0 ||
		e.Tags[eks.TagOwner] != eks.TagOwnerValue || e.Tags[eks.TagOperation] != o.ID.String() {
		t.Fatalf("entry %+v", e)
	}
	if a := e.Assoc[view]; a == nil || a.Scope.Type != types.AccessScopeTypeNamespace || a.Scope.Namespaces[0] != "team-a" {
		t.Fatalf("association %+v", e.Assoc)
	}
	v, err := p.VerifyApply(ctx, o)
	if err != nil || !v.Present || !v.MatchesExpected {
		t.Fatalf("VerifyApply %+v %v", v, err)
	}
	if v.Observed.Attributes["entry_broker_created"] != "true" || v.Observed.Attributes["entry_operation"] != o.ID.String() {
		t.Fatalf("attributes %v", v.Observed.Attributes)
	}
	// Hash binds principal+policy+scope only: a second Inspect agrees.
	if obs, _ := p.Inspect(ctx, o.Target); obs.Hash != v.Observed.Hash {
		t.Fatal("hash unstable")
	}
	// Not cleaned while the association remains.
	if del, err := p.CleanupEntry(ctx, o.Target, o.ID); err != nil || del {
		t.Fatalf("cleanup with association: %v %v", del, err)
	}
	r := op(providers.OpRevoke, view, nsEnt)
	if res, err := p.Revoke(ctx, r); err != nil || res.Outcome != providers.OutcomeApplied {
		t.Fatalf("Revoke %v %v", res, err)
	}
	if v, err := p.VerifyRevoke(ctx, r); err != nil || v.Present || !v.MatchesExpected {
		t.Fatalf("VerifyRevoke %+v %v", v, err)
	}
	if f.Entry("prod", alice) == nil {
		t.Fatal("revoke deleted the entry")
	}
	// Wrong creator operation: never deleted.
	if del, _ := p.CleanupEntry(ctx, o.Target, uuid.New()); del || f.Entry("prod", alice) == nil {
		t.Fatal("cleanup with foreign operation deleted the entry")
	}
	if del, err := p.CleanupEntry(ctx, o.Target, o.ID); err != nil || !del || f.Entry("prod", alice) != nil {
		t.Fatalf("cleanup: %v %v", del, err)
	}
	// Idempotent revoke on an absent association.
	if res, err := p.Revoke(ctx, r); err != nil || res.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatalf("second Revoke %v %v", res, err)
	}
}

// EKS-003: a preexisting entry is preserved; associations may be added to it,
// and it is never deleted.
func TestPreexistingEntryPreserved(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeAPIAndConfig)
	f.AddEntry("prod", alice, eks.EntryTypeStandard, map[string]string{"team": "platform"})
	f.Mutate(func(s *ekfake.State) { s.Clusters["prod"].Entries[alice].Groups = []string{"viewers"} })
	o := op(providers.OpApply, view, nsEnt)
	if obs, _ := p.Inspect(ctx, o.Target); obs.Present || obs.Attributes["entry_present"] != "true" || obs.Attributes["entry_broker_created"] != "false" {
		t.Fatalf("observed %+v", obs)
	}
	mustApply(t, p, o, providers.OutcomeApplied)
	if f.Calls("CreateAccessEntry") != 0 {
		t.Fatal("entry recreated")
	}
	if _, err := p.Revoke(ctx, op(providers.OpRevoke, view, nsEnt)); err != nil {
		t.Fatal(err)
	}
	if del, err := p.CleanupEntry(ctx, o.Target, o.ID); err != nil || del {
		t.Fatalf("cleanup of preexisting entry %v %v", del, err)
	}
	e := f.Entry("prod", alice)
	if e == nil || e.Tags["team"] != "platform" || e.Groups[0] != "viewers" || f.Calls("DeleteAccessEntry") != 0 {
		t.Fatalf("preexisting entry changed: %+v", e)
	}
}

// K6b: AssociateAccessPolicy is an upsert, so a present association (any
// scope, even identical) is never written over.
func TestPresentAssociationNeverWritten(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeAPI)
	f.AddEntry("prod", alice, eks.EntryTypeStandard, nil)
	f.Associate("prod", alice, view, nsScope)
	o := op(providers.OpApply, view, nsEnt)
	obs, err := p.Inspect(ctx, o.Target)
	if err != nil || !obs.Present || obs.Attributes["scope_type"] != "namespace" || obs.Attributes["namespaces"] != `["team-a"]` {
		t.Fatalf("Inspect %+v %v", obs, err)
	}
	mustApply(t, p, o, providers.OutcomeNoopAlreadyPresent)
	mustApply(t, p, op(providers.OpApply, view, clusterEnt), providers.OutcomeNoopAlreadyPresent)
	if f.Calls("AssociateAccessPolicy") != 0 {
		t.Fatal("associated over a present association")
	}
	// Live scope differs from the expected one: not verified, never revoked.
	if v, _ := p.VerifyApply(ctx, op(providers.OpApply, view, clusterEnt)); !v.Present || v.MatchesExpected {
		t.Fatalf("VerifyApply on different scope %+v", v)
	}
	if _, err := p.Revoke(ctx, op(providers.OpRevoke, view, clusterEnt)); !errors.Is(err, providers.ErrPermanent) ||
		f.Calls("DisassociateAccessPolicy") != 0 {
		t.Fatalf("Revoke on different scope: %v", err)
	}
}

// An association created between our readback and our write is overwritten
// by the upsert; the response's associatedAt != modifiedAt exposes it and the
// result is NOOP_ALREADY_PRESENT, never APPLIED (SEC-003).
func TestOverwriteDetected(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeAPI)
	f.AddEntry("prod", alice, eks.EntryTypeStandard, nil)
	f.Lag = 3 // reads keep showing the state before the next write
	if _, err := f.AssociateAccessPolicy(ctx, assocIn(admin)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.AssociateAccessPolicy(ctx, assocIn(view)); err != nil { // out of band, invisible to the next reads
		t.Fatal(err)
	}
	mustApply(t, p, op(providers.OpApply, view, nsEnt), providers.OutcomeNoopAlreadyPresent)
	if n := f.Calls("AssociateAccessPolicy"); n != 3 {
		t.Fatalf("AssociateAccessPolicy %d, want 3 (the race was not exercised)", n)
	}
}

func assocIn(policy string) *awseks.AssociateAccessPolicyInput {
	return &awseks.AssociateAccessPolicyInput{ClusterName: aws.String("prod"), PrincipalArn: aws.String(alice), PolicyArn: aws.String(policy), AccessScope: &nsScope}
}

// CORE-005: eventual consistency: readback lags the write; never verified
// until it shows the exact association.
func TestReadbackLag(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeAPI)
	o := op(providers.OpApply, view, nsEnt)
	mustApply(t, p, o, providers.OutcomeApplied)
	f.Lag = 2
	r := op(providers.OpRevoke, view, nsEnt)
	if _, err := p.Revoke(ctx, r); err != nil {
		t.Fatal(err)
	}
	if v, _ := p.VerifyRevoke(ctx, r); !v.Present || v.MatchesExpected {
		t.Fatalf("stale readback verified revoke: %+v", v)
	}
	if v, _ := p.VerifyRevoke(ctx, r); v.Present || !v.MatchesExpected {
		t.Fatalf("readback after lag: %+v", v)
	}
	// Transient read errors are errors, never "absent".
	f.FailNext("ListAssociatedAccessPolicies", &types.ServerException{Message: aws.String("boom")})
	if _, err := p.VerifyRevoke(ctx, r); err == nil || errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("transient error %v", err)
	}
}

// EKS-002 / T-11: a non-STANDARD entry is never associated to.
func TestNonStandardEntryBlocked(t *testing.T) {
	_, p := setupWithEntry(t, "EC2_LINUX")
	if _, err := p.Apply(context.Background(), op(providers.OpApply, view, nsEnt)); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("Apply onto EC2_LINUX entry: %v", err)
	}
}

func setupWithEntry(t *testing.T, typ string) (*ekfake.Fake, *eks.Provider) {
	f, p := setup(t, eks.AuthModeAPI)
	f.AddEntry("prod", alice, typ, nil)
	return f, p
}

// A permanent association failure never deletes the entry from Apply
// (Codex P3 H2): another grant may already depend on it. The worker's
// guarded, serialized cleanup decides; Reconcile reports it meanwhile.
func TestAssociateFailureKeepsEntry(t *testing.T) {
	f, p := setup(t, eks.AuthModeAPI)
	f.FailNext("AssociateAccessPolicy", &types.InvalidParameterException{Message: aws.String("bad scope")})
	if _, err := p.Apply(context.Background(), op(providers.OpApply, view, nsEnt)); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("Apply: %v", err)
	}
	if f.Entry("prod", alice) == nil || f.Calls("DeleteAccessEntry") != 0 {
		t.Fatal("Apply deleted the entry")
	}
}

// Codex P3 H5: the ownership hash binds the association's associatedAt and
// the entry's identity, so an association removed and recreated with the
// same policy and scope (or an entry recreated) is not the one we verified.
func TestReplacementChangesHash(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeAPI)
	o := op(providers.OpApply, view, nsEnt)
	mustApply(t, p, o, providers.OutcomeApplied)
	v, err := p.VerifyApply(ctx, o)
	if err != nil || !v.MatchesExpected {
		t.Fatalf("VerifyApply %+v %v", v, err)
	}
	f.Mutate(func(s *ekfake.State) {
		a := s.Clusters["prod"].Entries[alice].Assoc[view]
		a.AssociatedAt = a.AssociatedAt.Add(time.Second)
	})
	if obs, _ := p.Inspect(ctx, o.Target); !obs.Present || obs.Hash == v.Observed.Hash {
		t.Fatal("recreated association has the verified hash")
	}
	f.Mutate(func(s *ekfake.State) {
		e := s.Clusters["prod"].Entries[alice]
		e.Assoc[view].AssociatedAt = e.Assoc[view].AssociatedAt.Add(-time.Second)
		e.CreatedAt = e.CreatedAt.Add(time.Second)
	})
	if obs, _ := p.Inspect(ctx, o.Target); obs.Hash == v.Observed.Hash {
		t.Fatal("recreated entry has the verified hash")
	}
}

// Codex P3 H6: every readback carries the live cluster and entry tags so the
// worker evaluates the protect tag fresh before each mutation.
func TestObservedTags(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeAPI)
	f.AddEntry("prod", alice, eks.EntryTypeStandard, map[string]string{"protect": "yes"})
	obs, err := p.Inspect(ctx, target(view))
	if err != nil {
		t.Fatal(err)
	}
	if obs.Attributes[eks.AttrClusterTags] != `{"env":"prod"}` || obs.Attributes[eks.AttrEntryTags] != `{"protect":"yes"}` {
		t.Fatalf("attributes %v", obs.Attributes)
	}
}

func TestRejectsForeignTargets(t *testing.T) {
	_, p := setup(t, eks.AuthModeAPI)
	for name, tg := range map[string]providers.Target{
		"other region":   {EdgeKey: eks.Edge{Account: acct, Region: "eu-west-1", Cluster: "prod", PrincipalARN: alice, PolicyARN: view}.Key(), PrincipalID: "x"},
		"no principal":   {EdgeKey: edge(view).Key()},
		"entry not edge": {EdgeKey: edge(view).EntryKey(), PrincipalID: "x"},
	} {
		if _, err := p.Apply(context.Background(), providers.Operation{Target: tg, Entitlement: nsEnt, PrincipalID: tg.PrincipalID}); !errors.Is(err, providers.ErrPermanent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Entitlement must match the scope grammar.
	bad := domain.Entitlement{Kind: eks.KindAccessPolicy, Permission: eks.PermNamespace}
	if _, err := p.Apply(context.Background(), op(providers.OpApply, view, bad)); !errors.Is(err, providers.ErrPermanent) {
		t.Errorf("bad entitlement: %v", err)
	}
}

func TestDiscoverAndReconcile(t *testing.T) {
	ctx := context.Background()
	f, p := setup(t, eks.AuthModeAPI)
	f.AddEntry("prod", alice, eks.EntryTypeStandard, map[string]string{"managed-by": "terraform"})
	f.Associate("prod", alice, view, nsScope)
	node := "arn:aws:iam::111122223333:role/node"
	f.AddEntry("prod", node, "EC2_LINUX", nil)
	bob := "arn:aws:iam::111122223333:user/bob"
	f.AddEntry("prod", bob, eks.EntryTypeStandard, map[string]string{eks.TagOwner: eks.TagOwnerValue, eks.TagOperation: uuid.NewString()})
	scope := providers.Scope{Provider: domain.ProviderEKS, ScopeKey: eks.ClusterKey(acct, region, "prod")}
	rs, err := providers.DiscoverAll(ctx, p, scope)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]providers.Resource{}
	for _, r := range rs {
		by[r.Key] = r
	}
	ck := scope.ScopeKey
	if c := by[ck]; c.Kind != "resource" || c.Tags["env"] != "prod" || c.Metadata[eks.MetaAuthMode] != "API" || c.ProviderIDs[eks.IDName] != "prod" {
		t.Fatalf("cluster %+v", c)
	}
	en := by[edge(view).EntryKey()]
	if en.Kind != "resource" || en.Tags["managed-by"] != "terraform" || en.Metadata[eks.MetaEntryType] != "STANDARD" ||
		en.Metadata[eks.MetaBrokerCreated] != "false" {
		t.Fatalf("entry %+v", en)
	}
	if by[ck+"/entry/"+node].Metadata[eks.MetaEntryType] != "EC2_LINUX" {
		t.Fatal("node entry not discovered")
	}
	if by[ck+"/entry/"+bob].Metadata[eks.MetaBrokerCreated] != "true" {
		t.Fatal("broker entry not marked")
	}
	as := by[edge(view).Key()]
	if as.Kind != "edge" || !reflect.DeepEqual(as.ParentKeys, edge(view).ParentKeys()) || as.Metadata[eks.MetaScopeType] != "namespace" ||
		as.Metadata[eks.MetaNamespaces] != `["team-a"]` || as.Metadata[eks.MetaAssociatedAt] == "" {
		t.Fatalf("association %+v", as)
	}
	diffs, err := p.Reconcile(ctx, scope)
	if err != nil || len(diffs) != 1 || diffs[0].Kind != eks.DriftEntryRetained || diffs[0].EdgeKey != ck+"/entry/"+bob {
		t.Fatalf("Reconcile %+v %v", diffs, err)
	}
	f.Mutate(func(s *ekfake.State) { s.Clusters["prod"].Mode = eks.AuthModeConfigMapOnly })
	if diffs, err := p.Reconcile(ctx, scope); err != nil || len(diffs) != 1 || diffs[0].Kind != eks.DriftAccessModeUnsupported {
		t.Fatalf("Reconcile CONFIG_MAP %+v %v", diffs, err)
	}
}

// A cluster with many access entries is discovered in chunks of at most DiscoverPageSize entries (one
// ListAccessEntries page plus each entry's describe and associations); the cluster itself only in the first.
func TestDiscoverPages(t *testing.T) {
	ctx := context.Background()
	f, _ := setup(t, eks.AuthModeAPI)
	const n = 2*eks.DiscoverPageSize + 3
	for i := range n {
		pr := fmt.Sprintf("arn:aws:iam::111122223333:user/u%02d", i)
		f.AddEntry("prod", pr, eks.EntryTypeStandard, nil)
		f.Associate("prod", pr, view, nsScope)
	}
	scope := providers.Scope{Provider: domain.ProviderEKS, ScopeKey: eks.ClusterKey(acct, region, "prod")}
	seen := map[string]bool{}
	cursor, chunks := "", 0
	for {
		lists, describes := f.Calls("ListAccessEntries"), f.Calls("DescribeCluster")
		rs, next, err := eks.New(acct, region, f).Discover(ctx, scope, cursor)
		if err != nil {
			t.Fatalf("chunk %d: %v", chunks, err)
		}
		entries := 0
		for _, r := range rs {
			if seen[r.Key] {
				t.Fatalf("chunk %d repeats %s", chunks, r.Key)
			}
			seen[r.Key] = true
			if strings.Contains(r.Key, "/entry/") && r.Kind == "resource" {
				entries++
			}
		}
		wantDescribe := 0
		if chunks == 0 {
			wantDescribe = 1
		}
		if f.Calls("ListAccessEntries")-lists != 1 || f.Calls("DescribeCluster")-describes != wantDescribe || entries > eks.DiscoverPageSize {
			t.Fatalf("chunk %d: %d entries, %d list, %d describe-cluster calls", chunks, entries,
				f.Calls("ListAccessEntries")-lists, f.Calls("DescribeCluster")-describes)
		}
		chunks++
		if next == "" {
			break
		}
		cursor = next
	}
	if want := 1 + 2*n; len(seen) != want || chunks != 3 || !seen[scope.ScopeKey] {
		t.Fatalf("%d resources over %d chunks, want %d over 3", len(seen), chunks, want)
	}
	if _, _, err := eks.New(acct, region, f).Discover(ctx, scope, "bogus"); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("bad cursor: %v, want permanent", err)
	}
}
