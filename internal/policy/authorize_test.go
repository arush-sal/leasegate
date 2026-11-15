package policy_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

var now = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

const (
	repo  = "github/1234/repo/5678"
	edge  = "github/1234/repo/5678/collab/42"
	other = "github/1234/repo/9999" // fresh CONFIRMED_NON_TF, not a parent of edge
)

type memStore struct {
	evidence map[string]guard.Evidence
	edges    map[string]guard.Edge
	parents  map[string][]string
}

func (s memStore) TerraformEvidence(_ context.Context, k string) (guard.Evidence, bool, error) {
	e, ok := s.evidence[k]
	return e, ok, nil
}

func (s memStore) Edge(_ context.Context, k string) (guard.Edge, bool, error) {
	e, ok := s.edges[k]
	return e, ok, nil
}

func (s memStore) EdgeParents(_ context.Context, k string) ([]string, bool, error) {
	p, ok := s.parents[k]
	return p, ok, nil
}

func ev(st guard.TerraformStatus, age time.Duration) guard.Evidence {
	return guard.Evidence{Status: st, VerifiedAt: now.Add(-age), Digest: "sha256:e"}
}

func safeStore() memStore {
	return memStore{
		evidence: map[string]guard.Evidence{
			repo: ev(guard.ConfirmedNonTerraform, time.Hour), other: ev(guard.ConfirmedNonTerraform, time.Hour), edge: ev(guard.ConfirmedNonTerraform, time.Hour),
		},
		edges:   map[string]guard.Edge{},
		parents: map[string][]string{edge: {repo}},
	}
}

func authorizer(t *testing.T, e *policy.Engine, s guard.Store) *policy.Authorizer {
	t.Helper()
	g, err := guard.New(s, 24*time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return &policy.Authorizer{Engine: e, Guard: g, Now: func() time.Time { return now }}
}

var (
	requester = policy.Actor{GoogleSub: "sub-requester-1", Roles: []string{"requester"}, GroupsVerifiedAt: now}
	admin     = policy.Actor{GoogleSub: "sub-admin-1", Roles: []string{"admin"}, GroupsVerifiedAt: now}
)

func githubRead() policy.Request {
	return policy.Request{
		Action: policy.ActionRequestCreate, Provider: "github",
		ResourceKeys: []string{repo}, EdgeKey: edge,
		Entitlement:     policy.Entitlement{Kind: "repository_collaborator", Permission: "read"},
		DurationSeconds: 21600, Reason: "debug ci",
	}
}

func emergency(seconds int64) policy.Request {
	r := githubRead()
	r.Action, r.DurationSeconds, r.Reason, r.Entitlement.Permission = policy.ActionEmergencyCreate, seconds, "INC-1", "write"
	return r
}

func revoke() policy.Request {
	r := githubRead()
	r.Action, r.DurationSeconds, r.Reason = policy.ActionAdminRevoke, 0, "offboarding"
	return r
}

// EKS access policy association (docs/terraform-ownership.md section 3). The
// scope is not part of the key: AssociateAccessPolicy on an existing
// association replaces its scope (provider matrix K6b).
const (
	eksEntry = "aws/111122223333/eks/us-east-1/prod/entry/arn:aws:iam::111122223333:role/dev"
	eksAssoc = eksEntry + "/assoc/arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
)

func eksAssociate() policy.Request {
	return policy.Request{
		Action: policy.ActionRequestCreate, Provider: "eks",
		ResourceKeys: []string{"aws/111122223333/eks/us-east-1/prod", eksEntry}, EdgeKey: eksAssoc,
		Entitlement:     policy.Entitlement{Kind: "eks_access_policy_association", Permission: "cluster"},
		DurationSeconds: 3600, Reason: "debug",
	}
}

func withReq(r policy.Request, f func(*policy.Request)) policy.Request { f(&r); return r }

func withActor(a policy.Actor, verified time.Time) policy.Actor {
	a.GroupsVerifiedAt = verified
	return a
}

// TestAllowAllPolicyStillBlocked is the spec 7.5 adversarial acceptance:
// with a deliberately allow-all policy, the Go guards still deny a Terraform
// target, a preexisting GitHub membership and an EKS association with an
// incompatible scope (T-01, T-02, T-29), plus every other hard check.
func TestAllowAllPolicyStillBlocked(t *testing.T) {
	allowAllEngine := load(t, bundle(allowAll))
	tests := []struct {
		name   string
		mutate func(memStore)
		actor  policy.Actor
		req    policy.Request
		want   error
	}{
		{name: "control: safe request allowed", actor: requester, req: githubRead()},
		{
			name: "T-01 Terraform-protected target", actor: requester, req: githubRead(), want: guard.ErrProtectedTerraform,
			mutate: func(s memStore) { s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour) },
		},
		{
			name: "T-01 Terraform-protected edge via emergency", actor: admin, req: emergency(3600), want: guard.ErrProtectedTerraform,
			mutate: func(s memStore) { s.evidence[edge] = ev(guard.ProtectedTerraform, time.Hour) },
		},
		{
			name: "T-02 unknown ownership", actor: requester, req: githubRead(), want: guard.ErrOwnershipUnknown,
			mutate: func(s memStore) { delete(s.evidence, edge) },
		},
		{
			name: "T-02 stale evidence", actor: requester, req: githubRead(), want: guard.ErrEvidenceStale,
			mutate: func(s memStore) { s.evidence[repo] = ev(guard.ConfirmedNonTerraform, 25*time.Hour) },
		},
		{
			name: "preexisting edge revoke", actor: admin, req: revoke(), want: guard.ErrUnsafeRevocation,
			mutate: func(s memStore) { s.edges[edge] = guard.Edge{BrokerCreated: false, Removable: true} },
		},
		{name: "unknown edge revoke", actor: admin, req: revoke(), want: guard.ErrUnsafeRevocation},
		{name: "T-29 emergency 7200s", actor: admin, req: emergency(7200), want: guard.ErrEmergencyCap},
		{
			name: "T-29 emergency on TF target", actor: admin, req: emergency(3600), want: guard.ErrProtectedTerraform,
			mutate: func(s memStore) { s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour) },
		},
		{
			name: "spec 7.5 preexisting GitHub membership", actor: requester, want: guard.ErrEdgeExists,
			req:    withReq(githubRead(), func(r *policy.Request) { r.Entitlement.Permission = "write" }),
			mutate: func(s memStore) { s.edges[edge] = guard.Edge{BrokerCreated: false, Removable: true} },
		},
		{
			name: "spec 7.5 EKS association with incompatible scope", actor: requester, req: eksAssociate(), want: guard.ErrEdgeExists,
			mutate: func(s memStore) {
				for _, k := range append(eksAssociate().ResourceKeys, eksAssoc) {
					s.evidence[k] = ev(guard.ConfirmedNonTerraform, time.Hour)
				}
				s.parents[eksAssoc] = eksAssociate().ResourceKeys
				s.edges[eksAssoc] = guard.Edge{} // existing namespace-scoped association
			},
		},
		{
			name: "emergency onto preexisting membership", actor: admin, req: emergency(3600), want: guard.ErrEdgeExists,
			mutate: func(s memStore) { s.edges[edge] = guard.Edge{} },
		},
		{name: "emergency by non-admin", actor: requester, req: emergency(3600), want: guard.ErrAdminRequired},
		{
			name: "admin revoke by non-admin", actor: requester, req: revoke(), want: guard.ErrAdminRequired,
			mutate: func(s memStore) { s.edges[edge] = guard.Edge{BrokerCreated: true, Removable: true} },
		},
		{
			name: "admin revoke without reason", actor: admin, req: withReq(revoke(), func(r *policy.Request) { r.Reason = " " }), want: guard.ErrReasonRequired,
			mutate: func(s memStore) { s.edges[edge] = guard.Edge{BrokerCreated: true, Removable: true} },
		},
		{name: "negative duration wraps to positive", actor: requester, req: withReq(githubRead(), func(r *policy.Request) { r.DurationSeconds = -18446744073 }), want: policy.ErrInvalidRequest},
		{name: "negative emergency duration wraps to positive", actor: admin, req: emergency(-18446744073), want: policy.ErrInvalidRequest},
		{name: "zero duration", actor: requester, req: withReq(githubRead(), func(r *policy.Request) { r.DurationSeconds = 0 }), want: policy.ErrInvalidRequest},
		{name: "overflowing duration", actor: requester, req: withReq(githubRead(), func(r *policy.Request) { r.DurationSeconds = 1 << 62 }), want: policy.ErrInvalidRequest},
		{name: "duration above policy ceiling", actor: requester, req: func() policy.Request { r := githubRead(); r.DurationSeconds = 86401; return r }(), want: policy.ErrDurationExceedsPolicy},
		{name: "unknown action", actor: admin, req: func() policy.Request { r := githubRead(); r.Action = "grant.everything"; return r }(), want: policy.ErrInvalidRequest},
		// Codex finding 1: caller-chosen resource_keys cannot dodge a protected parent.
		{
			name: "protected parent omitted from resource_keys", actor: requester, want: guard.ErrScopeMismatch,
			req:    withReq(githubRead(), func(r *policy.Request) { r.ResourceKeys = []string{other} }),
			mutate: func(s memStore) { s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour) },
		},
		{
			name: "protected parent omitted is still checked for Terraform", actor: requester, want: guard.ErrProtectedTerraform,
			req:    withReq(githubRead(), func(r *policy.Request) { r.ResourceKeys = []string{other} }),
			mutate: func(s memStore) { s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour) },
		},
		{
			name: "extra unrelated resource key", actor: requester, want: guard.ErrScopeMismatch,
			req: withReq(githubRead(), func(r *policy.Request) { r.ResourceKeys = []string{repo, other} }),
		},
		{
			name: "unknown edge (no canonical parents, evidence fresh)", actor: requester, req: githubRead(), want: guard.ErrOwnershipUnknown,
			mutate: func(s memStore) { delete(s.parents, edge) },
		},
		// Codex finding 3: privileged actions need a fresh group verification.
		{name: "emergency with zero groups_verified_at", actor: withActor(admin, time.Time{}), req: emergency(3600), want: policy.ErrRoleStale},
		{name: "emergency with stale groups_verified_at", actor: withActor(admin, now.Add(-policy.DefaultMaxRoleAge-time.Second)), req: emergency(3600), want: policy.ErrRoleStale},
		{name: "emergency with future groups_verified_at", actor: withActor(admin, now.Add(time.Minute)), req: emergency(3600), want: policy.ErrRoleStale},
		{name: "emergency at max role age allowed", actor: withActor(admin, now.Add(-policy.DefaultMaxRoleAge)), req: emergency(3600)},
		{
			name: "admin revoke with stale groups_verified_at", actor: withActor(admin, now.Add(-time.Hour)), req: revoke(), want: policy.ErrRoleStale,
			mutate: func(s memStore) { s.edges[edge] = guard.Edge{BrokerCreated: true, Removable: true} },
		},
		{name: "requester unaffected by stale groups_verified_at", actor: withActor(requester, time.Time{}), req: githubRead()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := safeStore()
			if tt.mutate != nil {
				tt.mutate(s)
			}
			d, err := authorizer(t, allowAllEngine, s).Authorize(context.Background(), tt.actor, tt.req)
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v (decision %+v)", err, tt.want, d)
			}
			if tt.want != nil && tt.want != policy.ErrInvalidRequest && !d.Allow {
				t.Fatalf("test setup: allow-all policy should have allowed, got %+v", d)
			}
		})
	}
}

// TestRealPolicyAndGuard runs the embedded bundle; T-29 must be denied in both OPA and Go.
func TestRealPolicyAndGuard(t *testing.T) {
	e := load(t, policies.Bundle)

	d, err := authorizer(t, e, safeStore()).Authorize(context.Background(), requester, githubRead())
	if err != nil || !d.Allow || !d.RequiresApproval {
		t.Fatalf("safe request: %+v, %v", d, err)
	}

	d, err = authorizer(t, e, safeStore()).Authorize(context.Background(), admin, emergency(7200))
	if !errors.Is(err, policy.ErrPolicyDenied) || !errors.Is(err, guard.ErrEmergencyCap) || d.Allow {
		t.Fatalf("T-29 not denied by both layers: %+v, %v", d, err)
	}

	// FLOW-004: the per-day count reaches OPA as input.emergency.recent_count.
	full := emergency(3600)
	full.EmergencyRecent = 3
	if d, err := authorizer(t, e, safeStore()).Authorize(context.Background(), admin, full); !errors.Is(err, policy.ErrPolicyDenied) || d.Allow ||
		d.Input.Emergency == nil || d.Input.Emergency.RecentCount != 3 {
		t.Fatalf("emergency over the daily cap: %+v, %v", d, err)
	}
	if d, _ := authorizer(t, e, safeStore()).Authorize(context.Background(), requester, githubRead()); d.Input.Emergency != nil {
		t.Fatalf("non-emergency input carries emergency context: %+v", d.Input.Emergency)
	}

	s := safeStore()
	s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour)
	_, err = authorizer(t, e, s).Authorize(context.Background(), admin, emergency(3600))
	if !errors.Is(err, policy.ErrPolicyDenied) || !errors.Is(err, guard.ErrProtectedTerraform) {
		t.Fatalf("T-29 TF target not denied by both layers: %v", err)
	}

	s = safeStore()
	s.edges[edge] = guard.Edge{BrokerCreated: true, Removable: true}
	if _, err := authorizer(t, e, s).Authorize(context.Background(), admin, revoke()); err != nil {
		t.Fatalf("owned admin revoke: %v", err)
	}

	s = safeStore()
	s.edges[edge] = guard.Edge{}
	_, err = authorizer(t, e, s).Authorize(context.Background(), requester, githubRead())
	if !errors.Is(err, policy.ErrPolicyDenied) || !errors.Is(err, guard.ErrEdgeExists) {
		t.Fatalf("grant onto preexisting edge not denied by both layers: %v", err)
	}

	for _, perm := range []string{"admin", "superuser"} {
		r := emergency(3600)
		r.Entitlement.Permission = perm
		if _, err := authorizer(t, e, safeStore()).Authorize(context.Background(), admin, r); !errors.Is(err, policy.ErrPolicyDenied) {
			t.Fatalf("emergency %q permission not denied by policy: %v", perm, err)
		}
	}
	d, err = authorizer(t, e, safeStore()).Authorize(context.Background(), admin, emergency(3600))
	if err != nil || strings.Join(d.Constraints.AllowedGitHubPermissions, ",") != "read,triage,write" {
		t.Fatalf("emergency must return its permission ceiling: %+v, %v", d, err)
	}
}

// T-31: callers cannot supply ownership or actor claims; the policy sees server values.
func TestTamperedClaimsIgnored(t *testing.T) {
	for _, body := range []string{
		`{"action":"request.create","ownership":{"terraform":"CONFIRMED_NON_TF"}}`,
		`{"action":"request.create","actor":{"google_sub":"x","roles":["admin"]}}`,
		`{"action":"request.create","roles":["admin"]}`,
		`{"action":"request.create","duration_seconds":"60"}`,
		`{"action":"request.create"} {"action":"admin.revoke"}`,
		`{"Action":"request.create"}`,
		`{"action":"request.create","Edge_Key":"k"}`,
		`{"action":"request.create","entitlement":{"Permission":"admin"}}`,
		`{"action":"request.create","action":"admin.revoke"}`,
	} {
		if _, err := policy.DecodeRequest(strings.NewReader(body)); !errors.Is(err, policy.ErrInvalidRequest) {
			t.Errorf("tampered body accepted: %s (%v)", body, err)
		}
	}
	if _, err := policy.DecodeRequest(strings.NewReader(`{"action":"request.create","edge_key":"k"}`)); err != nil {
		t.Errorf("valid body rejected: %v", err)
	}

	// echo policy reports exactly what input it was given.
	echo := load(t, bundle(`decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 86400, "constraints": {},
	"reasons": [input.ownership.terraform, input.ownership.provider_edge, input.actor.google_sub, concat(",", input.actor.roles), concat(",", input.resource.resource_keys)]}`))
	s := safeStore()
	s.evidence[repo] = ev(guard.ProtectedTerraform, time.Hour)
	d, err := authorizer(t, echo, s).Authorize(context.Background(), requester, githubRead())
	if !errors.Is(err, guard.ErrProtectedTerraform) {
		t.Fatalf("err = %v", err)
	}
	want := []string{"PROTECTED_TF", "ABSENT", "sub-requester-1", "requester", repo}
	if strings.Join(d.Reasons, "|") != strings.Join(want, "|") {
		t.Fatalf("policy saw %v, want trusted %v", d.Reasons, want)
	}

	// Caller-supplied resource_keys never reach policy input; the canonical parents do.
	d, err = authorizer(t, echo, s).Authorize(context.Background(), requester, withReq(githubRead(), func(r *policy.Request) { r.ResourceKeys = []string{other} }))
	if !errors.Is(err, guard.ErrScopeMismatch) || !errors.Is(err, guard.ErrProtectedTerraform) {
		t.Fatalf("err = %v", err)
	}
	if strings.Join(d.Reasons, "|") != strings.Join(want, "|") {
		t.Fatalf("policy saw %v, want trusted %v", d.Reasons, want)
	}
}

// Codex finding 3: the max role age is configurable through the Authorizer.
func TestMaxRoleAgeConfigurable(t *testing.T) {
	a := authorizer(t, load(t, bundle(allowAll)), safeStore())
	a.MaxRoleAge = time.Minute
	if _, err := a.Authorize(context.Background(), withActor(admin, now.Add(-2*time.Minute)), emergency(3600)); !errors.Is(err, policy.ErrRoleStale) {
		t.Fatalf("err = %v, want ErrRoleStale", err)
	}
	if _, err := a.Authorize(context.Background(), withActor(admin, now.Add(-time.Minute)), emergency(3600)); err != nil {
		t.Fatalf("fresh admin denied: %v", err)
	}
}

// Codex finding 7: a nil Authorizer denies instead of panicking.
func TestNilAuthorizerDenies(t *testing.T) {
	var a *policy.Authorizer
	d, err := a.Authorize(context.Background(), admin, githubRead())
	if !errors.Is(err, policy.ErrPolicyError) || d.Allow || d.Code != policy.CodePolicyError {
		t.Fatalf("nil authorizer: %+v, %v", d, err)
	}
}

// T-24: OPA invalid/unavailable => new grants denied, owned revocation proceeds.
func TestOPAUnavailableDuringExpiry(t *testing.T) {
	broken, loadErr := policy.Load(context.Background(), bundle("decision := {"), evalTimeout)
	if loadErr == nil {
		t.Fatal("broken bundle loaded")
	}
	for name, e := range map[string]*policy.Engine{"invalid bundle (nil engine)": broken} {
		t.Run(name, func(t *testing.T) {
			s := safeStore()
			s.edges[edge] = guard.Edge{BrokerCreated: true, Removable: true}
			a := authorizer(t, e, s)
			d, err := a.Authorize(context.Background(), requester, githubRead())
			if !errors.Is(err, policy.ErrPolicyError) || d.Allow || d.Code != policy.CodePolicyError {
				t.Fatalf("new grant during outage: %+v, %v", d, err)
			}
			if err := a.Guard.AuthorizeOwnedRevocation(context.Background(), []string{repo}, edge); err != nil {
				t.Fatalf("owned revocation blocked during outage: %v", err)
			}
			s.evidence[edge] = ev(guard.ProtectedTerraform, time.Hour)
			if err := a.Guard.AuthorizeOwnedRevocation(context.Background(), []string{repo}, edge); !errors.Is(err, guard.ErrProtectedTerraform) {
				t.Fatalf("outage path removed TF edge: %v", err)
			}
		})
	}

	t.Run("evaluation timeout", func(t *testing.T) {
		e, err := policy.Load(context.Background(), bundle(`decision := {"allow": true, "requires_approval": false, "required_approvers": [], "max_duration_seconds": 86400, "constraints": {}, "reasons": []} if { not slow }

slow if {
	some i in numbers.range(1, 100000)
	some j in numbers.range(1, 100000)
	i == j + 1000000
}`), 50*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		s := safeStore()
		s.edges[edge] = guard.Edge{BrokerCreated: true, Removable: true}
		a := authorizer(t, e, s)
		if _, err := a.Authorize(context.Background(), requester, githubRead()); !errors.Is(err, policy.ErrPolicyError) {
			t.Fatalf("new grant on timeout: %v", err)
		}
		if err := a.Guard.AuthorizeOwnedRevocation(context.Background(), []string{repo}, edge); err != nil {
			t.Fatalf("owned revocation blocked: %v", err)
		}
	})
}
