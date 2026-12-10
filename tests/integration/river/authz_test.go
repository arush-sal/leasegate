//go:build integration

package riverit

import (
	"context"
	"encoding/json/v2"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/policies"
)

// snapshotGrant writes an APPROVED request whose server decision recorded the
// requester actor with roles (nil: no actor recorded), plus its PLANNED grant.
func snapshotGrant(t *testing.T, e *jobstest.Env, edge string, roles []string, emergency bool) db.Grant {
	t.Helper()
	return snapshotGrantFor(t, e, edge, roles, emergency, e.User, jobstest.Entitlement)
}

// snapshotGrantFor is snapshotGrant for beneficiary and entitlement.
func snapshotGrantFor(t *testing.T, e *jobstest.Env, edge string, roles []string, emergency bool, beneficiary uuid.UUID,
	entl domain.Entitlement) db.Grant {
	t.Helper()
	ent, _ := json.Marshal(entl)
	secs := int64(3600)
	action, entrypoint := policy.ActionRequestCreate, policy.EntrypointRequest
	if emergency { // what the API records for POST admin/emergency-grants
		action, entrypoint = policy.ActionEmergencyCreate, policy.EntrypointEmergency
	}
	in := policy.Input{SchemaVersion: policy.SchemaVersion, Action: action,
		Actor:       policy.Actor{GoogleSub: "alice", Roles: roles, Groups: []string{}, GroupsVerifiedAt: time.Now()},
		Beneficiary: policy.Principal{GoogleSub: "alice"}, DurationSeconds: secs}
	var evidence any = in
	if roles == nil { // a decision that recorded no actor at all
		evidence = map[string]any{"action": string(action)}
	}
	rec := audit.DecisionRecord{ID: uuid.New(), Entrypoint: string(entrypoint), Action: string(action),
		Code: "ALLOW", Allow: true, BundleSHA256: "sha256:test", InputDigest: "sha256:test", InputEvidence: evidence, GuardResult: "PASS", ActorID: &e.User}
	var g db.Grant
	if err := e.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if err := audit.RecordDecision(ctx, q, rec); err != nil {
			return err
		}
		scope := domain.Scope{Provider: domain.ProviderMock, EdgeKey: edge, Entitlement: entl, BeneficiaryID: beneficiary}
		req, err := q.InsertRequest(ctx, db.InsertRequestParams{RequesterID: e.User, BeneficiaryID: beneficiary, SourceChannel: "web",
			Provider: "mock", EdgeKey: edge, Entitlement: ent, ScopeHash: domain.ApprovedDiffHash(scope, 0), DurationSeconds: secs,
			Reason: "incident", Emergency: emergency, Status: string(domain.RequestApproved), RequiredApprovers: []string{}, DecisionID: &rec.ID})
		if err != nil {
			return err
		}
		g, err = q.InsertGrant(ctx, db.InsertGrantParams{RequestID: req.ID, Provider: "mock", EdgeKey: edge, Entitlement: ent,
			ApprovedDurationSeconds: secs, Emergency: emergency, ApprovedDiffHash: domain.ApprovedDiffHash(scope, secs)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return g
}

// The worker's real provision authorizer (OPA bundle + Go guard) evaluates
// the requester as recorded with the request's server decision; a missing
// snapshot is a policy evaluation error and emergency needs a recorded admin
// (the worker's own hard guard denies a non-admin one before OPA runs).
func TestPolicyAuthorizerProvision(t *testing.T) {
	e := jobstest.New(t, "")
	engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	w := e.Worker(jobstest.Fast)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: &policy.Authorizer{Engine: engine, Guard: e.Guard()}}

	for name, c := range map[string]struct {
		grant      func(edge string) db.Grant
		want       domain.GrantState
		wantReason domain.ReasonCode
		guardDeny  bool
	}{
		"requester snapshot": {func(edge string) db.Grant { return snapshotGrant(t, e, edge, []string{"requester"}, false) }, domain.GrantActive, "", false},
		"no snapshot":        {func(edge string) db.Grant { return e.Grant(edge, time.Hour) }, domain.GrantBlocked, domain.ReasonPolicyEvaluationError, false},
		"auditor only":       {func(edge string) db.Grant { return snapshotGrant(t, e, edge, []string{"auditor"}, false) }, domain.GrantBlocked, domain.ReasonPolicyDenied, false},
		"emergency no admin": {func(edge string) db.Grant { return snapshotGrant(t, e, edge, []string{"requester"}, true) }, domain.GrantBlocked, domain.ReasonPolicyDenied, true},
		"emergency admin":    {func(edge string) db.Grant { return snapshotGrant(t, e, edge, []string{"requester", "admin"}, true) }, domain.GrantActive, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			before := e.Mock.Calls("Apply")
			g := c.grant(e.ManageableEdge(uuid.NewString()[:8]))
			if err := w.Provision(ctx, g.ID); err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(g.ID); s != string(c.want) || r != string(c.wantReason) {
				t.Fatalf("grant %s/%s, want %s/%s", s, r, c.want, c.wantReason)
			}
			applied := e.Mock.Calls("Apply") - before
			if (c.want == domain.GrantActive) != (applied == 1) {
				t.Fatalf("Apply calls %d for %s", applied, c.want)
			}
			if c.guardDeny {
				if n := e.Count(`SELECT count(*) FROM policy_decisions WHERE NOT allow AND guard_result = 'DENY' AND guard_error LIKE '%admin%'
					AND id IN (SELECT decision_id FROM audit_events WHERE entity_type = 'grant' AND entity_id = $1)`, g.ID); n != 1 {
					t.Fatal("hard-guard admin denial not recorded")
				}
				return
			}
			if n := e.Count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = $1 AND action = $2 AND actor_id = $3 AND bundle_sha256 = $4
				AND id IN (SELECT decision_id FROM audit_events WHERE entity_type = 'grant' AND entity_id = $5)`,
				jobs.EntrypointProvision, jobs.ActionProvision, e.User, engine.Digest(), g.ID); c.wantReason != domain.ReasonPolicyEvaluationError && n == 0 {
				t.Fatal("provision decision not recorded with the bundle digest")
			}
		})
	}
}

// TF-001: the guard runs again right before the provider write. Evidence that
// changes between preflight and Apply (a protect tag appears, the observation
// goes stale) blocks the write; the APPLY op is NOT_APPLIED.
func TestGuardRecheckBeforeApply(t *testing.T) {
	for name, c := range map[string]struct {
		change func(e *jobstest.Env, repo string)
		want   domain.ReasonCode
	}{
		"tag added": {func(e *jobstest.Env, repo string) { e.Resource(repo, true, "MANAGEABLE", time.Now()) }, domain.ReasonProtectedTerraform},
		"evidence stale": {func(e *jobstest.Env, repo string) {
			e.Resource(repo, false, "MANAGEABLE", time.Now().Add(-25*time.Hour))
		}, domain.ReasonEvidenceStale},
		"selection EXCLUDED": {func(e *jobstest.Env, repo string) { e.Select(repo, "EXCLUDED") }, domain.ReasonOwnershipUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			w := e.Worker(jobstest.Fast)
			edge := e.ManageableEdge("recheck")
			g := e.Grant(edge, time.Hour)
			e.Mock.FailNext("Apply", errors.New("transient: throttled"))
			if err := w.Provision(ctx, g.ID); err == nil {
				t.Fatal("transient Apply failure not retried")
			}
			if s, _ := e.State(g.ID); s != string(domain.GrantProvisioning) {
				t.Fatalf("after transient failure %s, want PROVISIONING", s)
			}
			c.change(e, "mock/"+jobstest.Scope+"/repo/recheck")
			if err := w.Provision(ctx, g.ID); err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(g.ID); s != string(domain.GrantBlocked) || r != string(c.want) {
				t.Fatalf("grant %s/%s, want BLOCKED/%s", s, r, c.want)
			}
			if n := e.Mock.Calls("Apply"); n != 1 {
				t.Fatalf("Apply calls %d, want only the failed one", n)
			}
			if s := e.Str(`SELECT state FROM provider_operations WHERE grant_id = $1 AND kind = 'APPLY'`, g.ID); s != "NOT_APPLIED" {
				t.Fatalf("APPLY op %s", s)
			}
		})
	}
}

// The worker's own guard derives Admin from the request's recorded, allowed
// server decision (the actor's admin role), never from the grant's emergency
// flag: even an allow-all provision policy cannot carry a non-admin emergency
// grant past the hard guard.
func TestWorkerGuardAdminFromRecordedDecision(t *testing.T) {
	e := jobstest.New(t, "")
	w := e.Worker(jobstest.Fast) // AllowAll authorizer: only the Go guard stands
	for name, c := range map[string]struct {
		roles      []string
		want       domain.GrantState
		wantReason domain.ReasonCode
	}{
		"emergency no admin": {[]string{"requester"}, domain.GrantBlocked, domain.ReasonPolicyDenied},
		"emergency admin":    {[]string{"requester", "admin"}, domain.GrantActive, ""},
		// No roles in the recorded evidence is not admin: deny, never a scan error.
		"emergency no actor recorded": {nil, domain.GrantBlocked, domain.ReasonPolicyDenied},
	} {
		t.Run(name, func(t *testing.T) {
			before := e.Mock.Calls("Apply")
			g := snapshotGrant(t, e, e.ManageableEdge(uuid.NewString()[:8]), c.roles, true)
			if err := w.Provision(ctx, g.ID); err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(g.ID); s != string(c.want) || r != string(c.wantReason) {
				t.Fatalf("grant %s/%s, want %s/%s", s, r, c.want, c.wantReason)
			}
			if applied := e.Mock.Calls("Apply") - before; (c.want == domain.GrantActive) != (applied == 1) {
				t.Fatalf("Apply calls %d for %s", applied, c.want)
			}
		})
	}
}

// Codex P1 #3 / T-05 through the production authorizer (OPA bundle + Go
// guard, not AllowAll): two grants on one edge make one Apply; the second
// shares the exact verified broker-owned assignment with no provider write;
// the first expiry is RELEASED, the last REVOKED with one Revoke. An
// externally owned (OBSERVED) edge is still denied ALREADY_HAS_ACCESS.
func TestSharedEdgePolicyAuthorizer(t *testing.T) {
	e := jobstest.New(t, "")
	engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	w := e.Worker(jobstest.Fast)
	w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: &policy.Authorizer{Engine: engine, Guard: e.Guard()}}
	edge := e.ManageableEdge("shared-real")
	first, second := snapshotGrant(t, e, edge, []string{"requester"}, false), snapshotGrant(t, e, edge, []string{"requester"}, false)
	for _, g := range []db.Grant{first, second} {
		if err := w.Provision(ctx, g.ID); err != nil {
			t.Fatal(err)
		}
		if s, r := e.State(g.ID); s != string(domain.GrantActive) {
			t.Fatalf("grant %s %s/%s, want ACTIVE", g.ID, s, r)
		}
	}
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply %d, want 1", n)
	}
	if n := e.Count(`SELECT count(*) FROM grant_assignment_refs WHERE state = 'ACTIVE'`); n != 2 {
		t.Fatalf("%d active refs, want 2", n)
	}
	if n := e.Count(`SELECT count(*) FROM policy_decisions WHERE allow AND guard_result = 'PASS' AND bundle_sha256 = $1
		AND input_evidence->'ownership'->>'provider_edge' = 'BROKER_OWNED_VERIFIED'
		AND id IN (SELECT decision_id FROM audit_events WHERE entity_type = 'grant' AND entity_id = $2)`, engine.Digest(), second.ID); n != 1 {
		t.Fatal("share decision not recorded with provider_edge BROKER_OWNED_VERIFIED")
	}
	if err := w.Revoke(ctx, first.ID, jobs.RevokeExpire); err != nil {
		t.Fatal(err)
	}
	if s, r := e.State(first.ID); s != string(domain.GrantReleased) || r != string(domain.ReasonReleasedShared) {
		t.Fatalf("first %s/%s, want RELEASED/RELEASED_SHARED", s, r)
	}
	if n := e.Mock.Calls("Revoke"); n != 0 {
		t.Fatal("first expiry removed the shared edge")
	}
	if err := w.Revoke(ctx, second.ID, jobs.RevokeExpire); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.State(second.ID); s != string(domain.GrantRevoked) {
		t.Fatalf("second %s, want REVOKED", s)
	}
	if n := e.Mock.Calls("Revoke"); n != 1 {
		t.Fatalf("Revoke %d, want 1", n)
	}

	// Externally owned: preexisting edge, then a second grant on it once OBSERVED.
	ext := e.ManageableEdge("external-real")
	e.Mock.Seed(ext, expectedAttrs(e))
	for range 2 {
		g := snapshotGrant(t, e, ext, []string{"requester"}, false)
		if err := w.Provision(ctx, g.ID); err != nil {
			t.Fatal(err)
		}
		if s, r := e.State(g.ID); s != string(domain.GrantBlocked) || r != string(domain.ReasonAlreadyHasAccess) {
			t.Fatalf("external edge grant %s/%s, want BLOCKED/ALREADY_HAS_ACCESS", s, r)
		}
	}
	if s := e.Str(`SELECT state||':'||broker_created FROM provider_assignments WHERE edge_key = $1`, ext); s != "OBSERVED:false" {
		t.Fatalf("external assignment %s", s)
	}
	if n := e.Mock.Calls("Apply"); n != 1 {
		t.Fatalf("Apply %d after external grants, want 1", n)
	}
}

// Codex P1 re-review #3 (T-05): only an assignment that is exactly this
// grant's expected post-state is shared. A grant on the same edge key with a
// different entitlement or beneficiary never gets a share reference, so the
// first grant's expiry still removes the edge (REVOKED, one Revoke) instead
// of RELEASED with the access left in place.
func TestShareRequiresExpectedPostState(t *testing.T) {
	for name, mk := range map[string]func(e *jobstest.Env, edge string) db.Grant{
		"different entitlement": func(e *jobstest.Env, edge string) db.Grant {
			return snapshotGrantFor(t, e, edge, []string{"requester"}, false, e.User, domain.Entitlement{Kind: jobstest.Entitlement.Kind, Permission: "write"})
		},
		"different beneficiary": func(e *jobstest.Env, edge string) db.Grant {
			return snapshotGrantFor(t, e, edge, []string{"requester"}, false, e.Admin, jobstest.Entitlement)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := jobstest.New(t, "")
			engine, err := policy.Load(ctx, policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{ApproverGroups: []string{"group:platform-approvers@example.com"}}))
			if err != nil {
				t.Fatal(err)
			}
			w := e.Worker(jobstest.Fast)
			w.Authorizer = jobs.PolicyAuthorizer{Store: e.Store, Authz: &policy.Authorizer{Engine: engine, Guard: e.Guard()}}
			edge := e.ManageableEdge("share-mismatch")
			first := snapshotGrant(t, e, edge, []string{"requester"}, false)
			if err := w.Provision(ctx, first.ID); err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(first.ID); s != string(domain.GrantActive) {
				t.Fatalf("first %s/%s, want ACTIVE", s, r)
			}
			second := mk(e, edge)
			var snooze *river.JobSnoozeError
			if err := w.Provision(ctx, second.ID); err != nil && !errors.As(err, &snooze) {
				t.Fatal(err)
			}
			if s, r := e.State(second.ID); s != string(domain.GrantBlocked) || r != string(domain.ReasonScopeConflict) {
				t.Fatalf("second %s/%s, want BLOCKED/SCOPE_CONFLICT", s, r)
			}
			if n := e.Count(`SELECT count(*) FROM grant_assignment_refs WHERE grant_id = $1`, second.ID); n != 0 {
				t.Fatal("mismatched grant got a share reference")
			}
			if err := w.Revoke(ctx, first.ID, jobs.RevokeExpire); err != nil {
				t.Fatal(err)
			}
			if s, r := e.State(first.ID); s != string(domain.GrantRevoked) {
				t.Fatalf("first expiry %s/%s, want REVOKED", s, r)
			}
			if n := e.Mock.Calls("Revoke"); n != 1 {
				t.Fatalf("Revoke %d, want 1", n)
			}
			if n := e.Mock.Calls("Apply"); n != 1 {
				t.Fatalf("Apply %d, want 1", n)
			}
		})
	}
}
