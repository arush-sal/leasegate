//go:build integration

package jobs_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/awsiam/iamfake"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/eks/ekfake"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Every test here runs the real worker against PostgreSQL with the IAM
// adapter over iamfake and the EKS adapter over ekfake: no AWS call is ever
// made. These stand in for the Phase 3 sandbox exit gate (PENDING-SANDBOX).

const (
	ekRegion = "us-east-1"
	aliceARN = "arn:aws:iam::" + acct + ":user/alice"
	viewARN  = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
	adminARN = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy"
	editARN  = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"
)

var (
	entNS      = domain.Entitlement{Kind: eks.KindAccessPolicy, Permission: eks.PermNamespace, EKS: &domain.EKSEntitlement{Namespaces: []string{"team-a"}}}
	entCluster = domain.Entitlement{Kind: eks.KindAccessPolicy, Permission: eks.PermCluster}
	nsA        = types.AccessScope{Type: types.AccessScopeTypeNamespace, Namespaces: []string{"team-a"}}
	allowlist  = eks.ClusterConfig{AllowedPolicyARNs: []string{viewARN, adminARN}, AllowedNamespaces: []string{"team-a", "team-b"},
		AllowClusterScope: true}
)

type eksEnv struct {
	*jobstest.Env
	f    *ekfake.Fake
	iamf *iamfake.Fake
	w    *jobs.Worker
}

// newEKS builds the aws scope (alice discovered, MANAGEABLE, mapped unless
// unmapped) and the prod cluster. prep runs on the fake before discovery;
// exclude keys stay unselected.
func newEKS(t *testing.T, mapped bool, prep func(*ekfake.Fake), exclude ...string) *eksEnv {
	t.Helper()
	e := jobstest.New(t, "")
	iamf := iamfake.New(acct)
	alice := iamf.AddUser("alice", nil)
	w := e.Worker(jobstest.Fast)
	e.AWS(w, iamf)
	if mapped {
		e.MapIAM(awsiam.UserKey(acct, "alice"), alice.ID)
	}
	f := ekfake.New(acct, ekRegion)
	f.AddCluster("prod", eks.AuthModeAPIAndConfig, nil)
	if prep != nil {
		prep(f)
	}
	e.EKS(w, f, acct, ekRegion, "prod", allowlist, exclude...)
	return &eksEnv{Env: e, f: f, iamf: iamf, w: w}
}

func assocKey(cluster, policy string) string {
	return eks.Edge{Account: acct, Region: ekRegion, Cluster: cluster, PrincipalARN: aliceARN, PolicyARN: policy}.Key()
}

func (x *eksEnv) want(id uuid.UUID, state domain.GrantState, reason string) {
	x.T.Helper()
	if s, r := x.State(id); s != string(state) || r != reason {
		x.T.Fatalf("grant %s/%s, want %s/%s", s, r, state, reason)
	}
}

func (x *eksEnv) provision(g db.Grant) {
	x.T.Helper()
	if err := provision(x.T.(*testing.T), x.w, g.ID); err != nil {
		x.T.Fatal(err)
	}
}

// revoke drives op until the grant leaves the revoke side (readback lag
// returns ErrStillPresent, which River would retry).
func (x *eksEnv) revoke(g db.Grant, op string) {
	x.T.Helper()
	for range 20 {
		err := x.w.Revoke(context.Background(), g.ID, op)
		if err == nil {
			return
		}
		if !errors.Is(err, jobs.ErrStillPresent) {
			x.T.Fatal(err)
		}
		op = ""
	}
	x.T.Fatal("revoke never settled")
}

// Spec 15 Phase 3 done-when: entry/policy association and safe expiry.
func TestEKSLifecycleCreatesAndCleansEntry(t *testing.T) {
	x := newEKS(t, true, nil)
	edge := assocKey("prod", viewARN)
	g := x.EKSGrant(edge, entNS, time.Hour)
	x.provision(g)
	x.want(g.ID, domain.GrantActive, "")
	en := x.f.Entry("prod", aliceARN)
	if en == nil || en.Type != eks.EntryTypeStandard || en.Tags[eks.TagOwner] != eks.TagOwnerValue || len(en.Groups) != 0 {
		t.Fatalf("entry %+v", en)
	}
	if a := en.Assoc[viewARN]; a == nil || a.Scope.Type != types.AccessScopeTypeNamespace || a.Scope.Namespaces[0] != "team-a" {
		t.Fatalf("association %+v", en.Assoc)
	}
	if n := x.Count(`SELECT count(*) FROM provider_assignments WHERE provider = 'eks' AND edge_key = $1 AND broker_created
		AND state = 'PRESENT_VERIFIED'`, edge); n != 1 {
		t.Fatalf("%d owned assignments", n)
	}
	// Expiry path: reconcile expires it, the revoke job removes it.
	if _, err := x.Pool.Exec(context.Background(), `UPDATE grants SET activated_at = activated_at - interval '2 hours',
		expires_at = expires_at - interval '2 hours' WHERE id = $1`, g.ID); err != nil {
		t.Fatal(err)
	}
	c, err := x.w.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.w.Reconcile(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	x.revoke(g, jobs.RevokeExpire)
	if s, _ := x.State(g.ID); s != string(domain.GrantRevoked) {
		t.Fatalf("grant %s after expiry", s)
	}
	if x.f.Entry("prod", aliceARN) != nil {
		t.Fatal("broker entry not cleaned up after the last association")
	}
	if n := x.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.eks_entry_deleted'`, g.ID); n != 1 {
		t.Fatalf("entry deletion audited %d times", n)
	}
	x.VerifyChain("grant", g.ID)
}

// EKS-003: a preexisting (admin-selected) entry gets the association and is
// preserved after expiry: never deleted, never changed.
func TestEKSPreexistingEntryPreserved(t *testing.T) {
	x := newEKS(t, true, func(f *ekfake.Fake) {
		f.AddEntry("prod", aliceARN, eks.EntryTypeStandard, map[string]string{"team": "platform"})
	})
	g := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
	x.provision(g)
	x.want(g.ID, domain.GrantActive, "")
	x.revoke(g, jobs.RevokeSurrender)
	x.want(g.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
	en := x.f.Entry("prod", aliceARN)
	if en == nil || en.Tags["team"] != "platform" || len(en.Assoc) != 0 || x.f.Calls("CreateAccessEntry")+x.f.Calls("DeleteAccessEntry") != 0 {
		t.Fatalf("preexisting entry not preserved: %+v", en)
	}
}

// A preexisting entry nobody reviewed, or one an admin EXCLUDED or that
// carries the protect tag, is never written to.
func TestEKSPreexistingEntryNeedsSelection(t *testing.T) {
	entry := eks.Edge{Account: acct, Region: ekRegion, Cluster: "prod", PrincipalARN: aliceARN}.EntryKey()
	for name, c := range map[string]struct {
		tags    map[string]string
		exclude bool
		sel     string
		reason  domain.ReasonCode
	}{
		"unselected":     {exclude: true, reason: domain.ReasonOwnershipUnknown},
		"excluded":       {exclude: true, sel: "EXCLUDED", reason: domain.ReasonOwnershipUnknown},
		"protect-tagged": {tags: map[string]string{jobstest.ProtectKey: jobstest.ProtectValue}, reason: domain.ReasonProtectedTerraform},
	} {
		t.Run(name, func(t *testing.T) {
			var ex []string
			if c.exclude {
				ex = []string{entry}
			}
			x := newEKS(t, true, func(f *ekfake.Fake) { f.AddEntry("prod", aliceARN, eks.EntryTypeStandard, c.tags) }, ex...)
			if c.sel != "" {
				x.Select(entry, c.sel)
			}
			g := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
			x.provision(g)
			x.want(g.ID, domain.GrantBlocked, string(c.reason))
			if x.f.Writes() != 0 {
				t.Fatalf("%d writes", x.f.Writes())
			}
		})
	}
}

// T-04 / T-10: a present association with the same scope is preexisting
// access (observed, never owned); with a different scope it is an
// incompatible overlap. Neither is ever written over.
func TestEKSPresentAssociation(t *testing.T) {
	for name, c := range map[string]struct {
		ent    domain.Entitlement
		reason domain.ReasonCode
	}{
		"same scope":      {entNS, domain.ReasonAlreadyHasAccess},
		"different scope": {entCluster, domain.ReasonScopeConflict},
	} {
		t.Run(name, func(t *testing.T) {
			x := newEKS(t, true, func(f *ekfake.Fake) {
				f.AddEntry("prod", aliceARN, eks.EntryTypeStandard, nil)
				f.Associate("prod", aliceARN, viewARN, nsA)
			})
			edge := assocKey("prod", viewARN)
			g := x.EKSGrant(edge, c.ent, time.Hour)
			x.provision(g)
			x.want(g.ID, domain.GrantBlocked, string(c.reason))
			if x.f.Writes() != 0 || x.f.Entry("prod", aliceARN).Assoc[viewARN] == nil {
				t.Fatalf("writes %d onto a present association", x.f.Writes())
			}
			if c.reason == domain.ReasonAlreadyHasAccess {
				if s := x.Str(`SELECT state||':'||broker_created FROM provider_assignments WHERE edge_key = $1`, edge); s != "OBSERVED:false" {
					t.Fatalf("assignment %s", s)
				}
			}
		})
	}
}

// T-10: a second grant on our own association with another scope is rejected.
func TestEKSOverlappingScopeRejected(t *testing.T) {
	x := newEKS(t, true, nil)
	edge := assocKey("prod", viewARN)
	g1 := x.EKSGrant(edge, entNS, time.Hour)
	x.provision(g1)
	x.want(g1.ID, domain.GrantActive, "")
	g2 := x.EKSGrant(edge, entCluster, time.Hour)
	x.provision(g2)
	x.want(g2.ID, domain.GrantBlocked, string(domain.ReasonScopeConflict))
	if a := x.f.Entry("prod", aliceARN).Assoc[viewARN]; a == nil || a.Scope.Type != types.AccessScopeTypeNamespace || x.f.Calls("AssociateAccessPolicy") != 1 {
		t.Fatalf("association widened: %+v", a)
	}
}

// T-12: two grants share one exact association; the first release keeps it,
// the last removes it and cleans the broker entry.
func TestEKSSharedAssociation(t *testing.T) {
	x := newEKS(t, true, nil)
	edge := assocKey("prod", viewARN)
	g1, g2 := x.EKSGrant(edge, entNS, time.Hour), x.EKSGrant(edge, entNS, time.Hour)
	for _, g := range []db.Grant{g1, g2} {
		x.provision(g)
		x.want(g.ID, domain.GrantActive, "")
	}
	if n := x.f.Calls("AssociateAccessPolicy"); n != 1 {
		t.Fatalf("AssociateAccessPolicy %d, want 1", n)
	}
	x.revoke(g1, jobs.RevokeSurrender)
	x.want(g1.ID, domain.GrantReleased, string(domain.ReasonReleasedShared))
	if en := x.f.Entry("prod", aliceARN); en == nil || en.Assoc[viewARN] == nil {
		t.Fatal("first release removed the shared association")
	}
	x.revoke(g2, jobs.RevokeSurrender)
	x.want(g2.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
	if x.f.Entry("prod", aliceARN) != nil {
		t.Fatal("entry kept after the last association")
	}
}

// Refcount: two policies on one broker entry; the entry outlives the first
// revoke and goes with the last (its creator op is the first grant's).
func TestEKSEntryRefcount(t *testing.T) {
	x := newEKS(t, true, nil)
	g1 := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
	g2 := x.EKSGrant(assocKey("prod", adminARN), entCluster, time.Hour)
	for _, g := range []db.Grant{g1, g2} {
		x.provision(g)
		x.want(g.ID, domain.GrantActive, "")
	}
	if n := x.f.Calls("CreateAccessEntry"); n != 1 {
		t.Fatalf("CreateAccessEntry %d", n)
	}
	x.revoke(g1, jobs.RevokeSurrender)
	en := x.f.Entry("prod", aliceARN)
	if en == nil || en.Assoc[adminARN] == nil || en.Assoc[viewARN] != nil {
		t.Fatalf("after first revoke: %+v", en)
	}
	x.revoke(g2, jobs.RevokeSurrender)
	x.want(g2.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
	if x.f.Entry("prod", aliceARN) != nil {
		t.Fatal("entry kept after the last broker association")
	}
}

// T-11: node/system entries, protected clusters, CONFIG_MAP clusters,
// non-allowlisted policies and unmapped principals are blocked with no write.
func TestEKSBlockedTargets(t *testing.T) {
	for name, c := range map[string]struct {
		mapped  bool
		prep    func(*ekfake.Fake)
		cluster string
		policy  string
		reason  domain.ReasonCode
	}{
		"non-standard entry": {mapped: true, prep: func(f *ekfake.Fake) { f.AddEntry("prod", aliceARN, "EC2_LINUX", nil) },
			reason: domain.ReasonExternalPrerequisite},
		"config map cluster": {mapped: true, cluster: "legacy", reason: domain.ReasonExternalPrerequisite},
		"protected cluster":  {mapped: true, cluster: "infra", reason: domain.ReasonProtectedTerraform},
		"not allowlisted":    {mapped: true, policy: editARN, reason: domain.ReasonScopeConflict},
		"unmapped":           {reason: domain.ReasonExternalPrerequisite},
	} {
		t.Run(name, func(t *testing.T) {
			x := newEKS(t, c.mapped, c.prep)
			cluster, policy := "prod", viewARN
			if c.cluster != "" {
				cluster = c.cluster
				mode, tags := eks.AuthModeAPI, map[string]string{jobstest.ProtectKey: jobstest.ProtectValue}
				if cluster == "legacy" {
					mode, tags = eks.AuthModeConfigMapOnly, nil
				}
				x.f.AddCluster(cluster, mode, tags)
				x.EKS(x.w, x.f, acct, ekRegion, cluster, allowlist)
			}
			if c.policy != "" {
				policy = c.policy
			}
			before := x.f.Writes()
			g := x.EKSGrant(assocKey(cluster, policy), entNS, time.Hour)
			x.provision(g)
			x.want(g.ID, domain.GrantBlocked, string(c.reason))
			if x.f.Writes() != before {
				t.Fatalf("%d writes", x.f.Writes()-before)
			}
		})
	}
}

// The worker preflight refuses a cluster-scope grant for a policy outside cluster_scope_policy_arns.
func TestEKSClusterScopePolicyNotListed(t *testing.T) {
	x := newEKS(t, true, nil)
	if _, err := x.Pool.Exec(context.Background(), `UPDATE approved_provider_scopes SET eks_config = eks_config ||
		jsonb_build_object('allow_cluster_scope', false, 'cluster_scope_policy_arns', jsonb_build_array($1::text))
		WHERE provider = 'eks'`, adminARN); err != nil {
		t.Fatal(err)
	}
	before := x.f.Writes()
	g := x.EKSGrant(assocKey("prod", viewARN), entCluster, time.Hour)
	x.provision(g)
	x.want(g.ID, domain.GrantBlocked, string(domain.ReasonScopeConflict))
	if x.f.Writes() != before {
		t.Fatalf("%d writes", x.f.Writes()-before)
	}
}

// CORE-005 / T-26: readback lags every write; ACTIVE and REVOKED only once
// readback shows the exact state.
func TestEKSReadbackLag(t *testing.T) {
	x := newEKS(t, true, nil)
	x.f.Lag = 4
	g := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
	x.provision(g)
	x.want(g.ID, domain.GrantActive, "")
	x.revoke(g, jobs.RevokeSurrender)
	x.want(g.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
	if en := x.f.Entry("prod", aliceARN); en != nil && len(en.Assoc) != 0 {
		t.Fatalf("association left: %+v", en)
	}
}

// Drift: an owned association's scope changed out of band is reported and
// then never removed (held ambiguous); a broker entry whose cleanup failed is
// reported retained.
func TestEKSDrift(t *testing.T) {
	ctx := context.Background()
	x := newEKS(t, true, nil)
	edge := assocKey("prod", viewARN)
	g := x.EKSGrant(edge, entNS, time.Hour)
	x.provision(g)
	x.want(g.ID, domain.GrantActive, "")
	x.f.Mutate(func(s *ekfake.State) {
		s.Clusters["prod"].Entries[aliceARN].Assoc[viewARN].Scope = types.AccessScope{Type: types.AccessScopeTypeCluster}
	})
	if n, err := x.w.ProviderDrift(ctx); err != nil || n != 1 {
		t.Fatalf("drift %d %v", n, err)
	}
	if k := x.Str(`SELECT kind FROM drift_events WHERE edge_key = $1`, edge); k != eks.DriftAssociationChanged {
		t.Fatalf("drift kind %q", k)
	}
	// The open drift makes the assignment non-removable: the guard holds it.
	if err := x.w.Revoke(ctx, g.ID, jobs.RevokeSurrender); err == nil {
		t.Fatal("revoke of a changed association did not hold")
	}
	x.want(g.ID, domain.GrantRevoking, string(domain.ReasonRevokeGuardDenied))
	if x.f.Calls("DisassociateAccessPolicy") != 0 {
		t.Fatal("changed association removed")
	}

	y := newEKS(t, true, nil)
	g2 := y.EKSGrant(edge, entNS, time.Hour)
	y.provision(g2)
	y.f.FailNext("DeleteAccessEntry", &types.ServerException{Message: aws.String("boom")})
	y.revoke(g2, jobs.RevokeSurrender)
	y.want(g2.ID, domain.GrantRevoked, string(domain.ReasonSurrendered)) // cleanup never gates REVOKED
	if n, err := y.w.ProviderDrift(ctx); err != nil || n != 1 {
		t.Fatalf("retained drift %d %v", n, err)
	}
	if k := y.Str(`SELECT kind FROM drift_events WHERE provider = 'eks'`); k != eks.DriftEntryRetained {
		t.Fatalf("drift kind %q", k)
	}
}

// ID-003 / Codex P3 H4: the IAM user is deleted and recreated under the same
// ARN after the mapping was recorded: the mapping still names the old unique
// ID, so the replacement user never gets an entry or association.
func TestEKSRecreatedIAMUserRefused(t *testing.T) {
	x := newEKS(t, true, nil)
	x.iamf.DeleteUser("alice")
	x.iamf.AddUser("alice", nil)
	g := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
	x.provision(g)
	x.want(g.ID, domain.GrantBlocked, string(domain.ReasonExternalPrerequisite))
	if x.f.Writes() != 0 {
		t.Fatalf("%d writes for a recreated principal", x.f.Writes())
	}
}

// Codex P3 H6: a protect tag added at AWS after discovery is honoured from
// the fresh readback before every mutation, without rediscovery.
func TestEKSFreshProtectTag(t *testing.T) {
	protect := func(tags *map[string]string) {
		if *tags == nil {
			*tags = map[string]string{}
		}
		(*tags)[jobstest.ProtectKey] = jobstest.ProtectValue
	}
	t.Run("provision onto a preexisting entry", func(t *testing.T) {
		x := newEKS(t, true, func(f *ekfake.Fake) { f.AddEntry("prod", aliceARN, eks.EntryTypeStandard, nil) })
		x.f.Mutate(func(s *ekfake.State) { protect(&s.Clusters["prod"].Entries[aliceARN].Tags) })
		g := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
		x.provision(g)
		x.want(g.ID, domain.GrantBlocked, string(domain.ReasonProtectedTerraform))
		if x.f.Writes() != 0 {
			t.Fatalf("%d writes", x.f.Writes())
		}
	})
	for name, tag := range map[string]func(*ekfake.State){
		"entry":   func(s *ekfake.State) { protect(&s.Clusters["prod"].Entries[aliceARN].Tags) },
		"cluster": func(s *ekfake.State) { protect(&s.Clusters["prod"].Tags) },
	} {
		t.Run("revoke under a protected "+name, func(t *testing.T) {
			x := newEKS(t, true, nil)
			g := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
			x.provision(g)
			x.want(g.ID, domain.GrantActive, "")
			x.f.Mutate(tag)
			if err := x.w.Revoke(context.Background(), g.ID, jobs.RevokeSurrender); err == nil {
				t.Fatal("revoke under a fresh protect tag did not hold")
			}
			x.want(g.ID, domain.GrantRevoking, string(domain.ReasonRevokeGuardDenied))
			if x.f.Calls("DisassociateAccessPolicy")+x.f.Calls("DeleteAccessEntry") != 0 {
				t.Fatal("protected target mutated")
			}
		})
	}
}

// Codex P3 H3: provisioning (recheck through Apply) and entry cleanup
// (refcount through delete) are serialized by one entry lock across workers.
func TestEKSEntryLockSerializes(t *testing.T) {
	ctx := context.Background()
	x := newEKS(t, true, nil)
	entry := eks.Edge{Account: acct, Region: ekRegion, Cluster: "prod", PrincipalARN: aliceARN}.EntryKey()
	run := func(fn func() error) chan error {
		done := make(chan error, 1)
		go func() { done <- fn() }()
		return done
	}
	hold := func() func() {
		release, err := x.w.EKSEntryLock(ctx, entry)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	g := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
	release := hold()
	done := run(func() error {
		var snooze *river.JobSnoozeError
		for {
			if err := x.w.Provision(ctx, g.ID); !errors.As(err, &snooze) {
				return err
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	time.Sleep(300 * time.Millisecond)
	if n := x.f.Calls("CreateAccessEntry") + x.f.Calls("AssociateAccessPolicy"); n != 0 {
		t.Fatalf("%d writes while another worker held the entry lock", n)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	x.want(g.ID, domain.GrantActive, "")

	release = hold()
	done = run(func() error { return x.w.Revoke(ctx, g.ID, jobs.RevokeSurrender) })
	time.Sleep(300 * time.Millisecond)
	if x.f.Calls("DeleteAccessEntry") != 0 {
		t.Fatal("entry deleted while another worker held the entry lock")
	}
	release()
	if err := <-done; err != nil && !errors.Is(err, jobs.ErrStillPresent) {
		t.Fatal(err)
	}
	x.revoke(g, "")
	x.want(g.ID, domain.GrantRevoked, string(domain.ReasonSurrendered))
	if x.f.Entry("prod", aliceARN) != nil {
		t.Fatal("entry not cleaned after the lock was released")
	}
}

// rc.6 force revoke: an IaC-owned access entry (preexisting, admin-selected)
// or the cluster gets the protect tag after our association was applied. The
// normal revoke holds; force removes only LeaseGate's delta, our association,
// and never touches the entry.
func TestEKSForceRevokeRemovesOnlyOurAssociation(t *testing.T) {
	for name, tag := range map[string]func(*ekfake.State){
		"entry": func(s *ekfake.State) {
			s.Clusters["prod"].Entries[aliceARN].Tags[jobstest.ProtectKey] = jobstest.ProtectValue
		},
		"cluster": func(s *ekfake.State) {
			s.Clusters["prod"].Tags = map[string]string{jobstest.ProtectKey: jobstest.ProtectValue}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			x := newEKS(t, true, func(f *ekfake.Fake) {
				f.AddEntry("prod", aliceARN, eks.EntryTypeStandard, map[string]string{"team": "platform"})
			})
			g := x.EKSGrant(assocKey("prod", viewARN), entNS, time.Hour)
			x.provision(g)
			x.want(g.ID, domain.GrantActive, "")
			x.f.Mutate(tag)
			if err := x.w.Revoke(ctx, g.ID, jobs.RevokeSurrender); err == nil {
				t.Fatal("revoke under a protect tag did not hold")
			}
			x.want(g.ID, domain.GrantRevoking, string(domain.ReasonRevokeGuardDenied))
			a := jobs.RevokeArgs{GrantID: g.ID, Op: jobs.RevokeForce, Force: true, Operator: &x.Admin, Reason: "incident INC-2"}
			for range 20 {
				if err := x.w.RevokeJob(ctx, a); err == nil {
					break
				} else if !errors.Is(err, jobs.ErrStillPresent) {
					t.Fatal(err)
				}
			}
			x.want(g.ID, domain.GrantRevoked, string(domain.ReasonAdminRevoked))
			en := x.f.Entry("prod", aliceARN)
			if en == nil || en.Tags["team"] != "platform" || len(en.Assoc) != 0 {
				t.Fatalf("entry %+v: want kept, association removed", en)
			}
			if d, del := x.f.Calls("DisassociateAccessPolicy"), x.f.Calls("DeleteAccessEntry"); d != 1 || del != 0 {
				t.Fatalf("disassociate %d delete entry %d, want 1/0", d, del)
			}
			if n := x.Count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'grant.force_revoke'
				AND payload->'overrides' ? 'protect_tag_after_apply'`, g.ID); n != 1 {
				t.Fatalf("%d force audits with the protect-tag override", n)
			}
			x.VerifyChain("grant", g.ID)
		})
	}
}
