// Package jobstest seeds integration tests of the worker against a real,
// migrated PostgreSQL (pgtest) and the mock provider or the AWS IAM adapter
// over iamfake (never AWS).
package jobstest

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/awsiam/iamfake"
	"github.com/arush-sal/leasegate/internal/providers/mock"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

// Scope is the approved mock scope every Env creates; its protect tag is
// ProtectKey=ProtectValue.
const (
	Scope        = "acct-1"
	ProtectKey   = "managed-by"
	ProtectValue = "terraform"
)

// Env is one isolated database plus seed identities and a mock provider.
type Env struct {
	T     testing.TB
	DSN   string
	Pool  *pgxpool.Pool
	Store *postgres.Store
	Q     *db.Queries
	Mock  *mock.Provider
	Admin uuid.UUID // reviewer of selections; also an emergency requester
	User  uuid.UUID // requester and beneficiary
}

// New migrates a fresh database (goose + River) and seeds identities and the
// approved scope. mockPath "" keeps the mock in memory.
func New(t testing.TB, mockPath string) *Env {
	t.Helper()
	ctx := context.Background()
	dsn := pgtest.NewDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := jobs.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	e := &Env{T: t, DSN: dsn, Pool: pool, Store: &postgres.Store{Pool: pool}, Q: db.New(pool), Mock: mock.New(mockPath)}
	e.Admin = e.identity("admin")
	e.User = e.identity("alice")
	key, val := ProtectKey, ProtectValue
	if _, err := pool.Exec(ctx, `INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at,
		protect_tag_key, protect_tag_value) VALUES ('mock', $1, 'approved', $2, now(), $3, $4)`, Scope, e.Admin, key, val); err != nil {
		t.Fatal(err)
	}
	return e
}

// MockScope approves another mock scope (protect tag ProtectKey=ProtectValue) and returns its id.
func (e *Env) MockScope(key string) uuid.UUID {
	e.T.Helper()
	if _, err := e.Pool.Exec(context.Background(), `INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by,
		approved_at, protect_tag_key, protect_tag_value) VALUES ('mock', $1, 'approved', $2, now(), $3, $4)`, key, e.Admin,
		ProtectKey, ProtectValue); err != nil {
		e.T.Fatal(err)
	}
	return e.ScopeID(key)
}

// ScopeID returns the id of the mock scope key.
func (e *Env) ScopeID(key string) uuid.UUID {
	e.T.Helper()
	var id uuid.UUID
	if err := e.Pool.QueryRow(context.Background(), `SELECT id FROM approved_provider_scopes WHERE provider = 'mock' AND scope_key = $1`,
		key).Scan(&id); err != nil {
		e.T.Fatal(err)
	}
	return id
}

// Attach opens an Env on an existing, already seeded database (a helper
// subprocess sharing the parent test's database and mock file).
func Attach(t testing.TB, dsn, mockPath string) *Env {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &Env{T: t, DSN: dsn, Pool: pool, Store: &postgres.Store{Pool: pool}, Q: db.New(pool), Mock: mock.New(mockPath)}
}

func (e *Env) identity(name string) uuid.UUID {
	e.T.Helper()
	id, err := e.Q.UpsertIdentity(context.Background(), db.UpsertIdentityParams{Issuer: "https://dex.test", Subject: name,
		ConnectorID: "google", Email: name + "@example.com"})
	if err != nil {
		e.T.Fatal(err)
	}
	return id.ID
}

// Resource records a discovered resource. tagged = carries the protect tag;
// sel is "", "MANAGEABLE" or "EXCLUDED"; observed is the discovery time.
func (e *Env) Resource(key string, tagged bool, sel string, observed time.Time) {
	e.T.Helper()
	ctx := context.Background()
	r, err := e.Q.UpsertResource(ctx, db.UpsertResourceParams{Provider: "mock", Key: key, Kind: "resource",
		ParentKeys: []string{}, ProviderIds: []byte(`{}`), Metadata: []byte(`{}`)})
	if err != nil {
		e.T.Fatal(err)
	}
	if _, err := e.Q.UpsertTagObservation(ctx, db.UpsertTagObservationParams{ResourceID: r.ID, Key: key, TagProtected: tagged,
		TagEvidence: []byte(`{}`), ObservedAt: observed, EvidenceDigest: "sha256:" + key}); err != nil {
		e.T.Fatal(err)
	}
	if sel != "" {
		e.Select(key, sel)
	}
}

// Select records an admin selection for key.
func (e *Env) Select(key, sel string) {
	e.T.Helper()
	reason, at := "reviewed in test", time.Now()
	if _, err := e.Q.SetAdminSelection(context.Background(), db.SetAdminSelectionParams{Key: key, Selection: &sel,
		SelectedBy: &e.Admin, SelectionReason: &reason, SelectedAt: &at}); err != nil {
		e.T.Fatal(err)
	}
}

// Edge registers an edge resource with canonical parents.
func (e *Env) Edge(key string, parents ...string) {
	e.T.Helper()
	if _, err := e.Q.UpsertResource(context.Background(), db.UpsertResourceParams{Provider: "mock", Key: key, Kind: "edge",
		ParentKeys: parents, ProviderIds: []byte(`{}`), Metadata: []byte(`{}`)}); err != nil {
		e.T.Fatal(err)
	}
}

// ManageableEdge registers repo/<name> and the user as fresh, untagged,
// MANAGEABLE resources and returns the edge between them.
func (e *Env) ManageableEdge(name string) string {
	repo, user := "mock/"+Scope+"/repo/"+name, "mock/"+Scope+"/user/alice"
	e.Resource(repo, false, "MANAGEABLE", time.Now())
	e.Resource(user, false, "MANAGEABLE", time.Now())
	edge := repo + "/collaborator/alice"
	e.Edge(edge, repo, user)
	return edge
}

// Entitlement is the default test entitlement.
var Entitlement = domain.Entitlement{Kind: "repo", Permission: "read"}

// Grant inserts an APPROVED request and its PLANNED grant on edge.
func (e *Env) Grant(edge string, dur time.Duration) db.Grant {
	e.T.Helper()
	var g db.Grant
	if err := e.Store.InTx(context.Background(), func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		var err error
		g, err = InsertApproved(ctx, q, e.User, edge, dur)
		return err
	}); err != nil {
		e.T.Fatal(err)
	}
	return g
}

// InsertApproved writes an APPROVED request plus PLANNED grant in q's tx.
func InsertApproved(ctx context.Context, q *db.Queries, user uuid.UUID, edge string, dur time.Duration) (db.Grant, error) {
	ent, _ := json.Marshal(Entitlement)
	secs := int64(dur / time.Second)
	scope := domain.Scope{Provider: domain.ProviderMock, EdgeKey: edge, Entitlement: Entitlement, BeneficiaryID: user}
	req, err := q.InsertRequest(ctx, db.InsertRequestParams{RequesterID: user, BeneficiaryID: user, SourceChannel: "web",
		Provider: "mock", EdgeKey: edge, Entitlement: ent, ScopeHash: domain.ApprovedDiffHash(scope, 0),
		DurationSeconds: secs, Reason: "test", Status: string(domain.RequestApproved), RequiredApprovers: []string{}})
	if err != nil {
		return db.Grant{}, err
	}
	return q.InsertGrant(ctx, db.InsertGrantParams{RequestID: req.ID, Provider: "mock", EdgeKey: edge, Entitlement: ent,
		ApprovedDurationSeconds: secs, ApprovedDiffHash: domain.ApprovedDiffHash(scope, secs)})
}

// Guard returns a guard over the database evidence with a 24h TTL.
func (e *Env) Guard() *guard.Guard {
	e.T.Helper()
	g, err := guard.New(guard.DerivedParents{Store: postgres.NewGuardStore(e.Q), Derive: deriveParents}, guard.MaxEvidenceTTL, nil)
	if err != nil {
		e.T.Fatal(err)
	}
	return g
}

// Fast are short test timings.
var Fast = jobs.Options{Backoff: jobs.ExpBackoff(50*time.Millisecond, 200*time.Millisecond), Grace: time.Hour,
	JobTimeout: 5 * time.Second, RescueAfter: 10 * time.Second, VerifyPoll: 100 * time.Millisecond, VerifyTimeout: time.Minute}

// Worker returns a worker with the allow-all test authorizer and the env guard.
func (e *Env) Worker(o jobs.Options) *jobs.Worker {
	return &jobs.Worker{Store: e.Store, Providers: providers.Registry{domain.ProviderMock: e.Mock}, Guard: e.Guard(),
		Authorizer: AllowAll{}, Options: o}
}

// Start starts a River client for w and stops it on cleanup.
func Start(t testing.TB, w *jobs.Worker) *river.Client[pgx.Tx] {
	t.Helper()
	c, err := w.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = c.Stop(ctx)
	})
	return c
}

// Insert enqueues args with an insert-only client.
func (e *Env) Insert(args river.JobArgs, opts *river.InsertOpts) {
	e.T.Helper()
	c, err := jobs.NewInsertClient(e.Pool)
	if err != nil {
		e.T.Fatal(err)
	}
	if _, err := c.Insert(context.Background(), args, opts); err != nil {
		e.T.Fatal(err)
	}
}

// State returns a grant's state and reason ("" when NULL).
func (e *Env) State(id uuid.UUID) (state, reason string) {
	e.T.Helper()
	g, err := e.Q.GetGrant(context.Background(), id)
	if err != nil {
		e.T.Fatal(err)
	}
	if g.ReasonCode != nil {
		reason = *g.ReasonCode
	}
	return g.State, reason
}

// Count runs a count(*) query.
func (e *Env) Count(sql string, args ...any) (n int) {
	e.T.Helper()
	if err := e.Pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		e.T.Fatal(err)
	}
	return n
}

// Str runs a single-text query ("" on no rows).
func (e *Env) Str(sql string, args ...any) (s string) {
	e.T.Helper()
	err := e.Pool.QueryRow(context.Background(), sql, args...).Scan(&s)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		e.T.Fatal(err)
	}
	return s
}

// WaitState waits until the grant reaches want.
func (e *Env) WaitState(id uuid.UUID, want domain.GrantState, d time.Duration) {
	e.T.Helper()
	Eventually(e.T, d, fmt.Sprintf("grant %s %s", id, want), func() bool { s, _ := e.State(id); return s == string(want) })
}

// VerifyChain fails the test unless the entity's audit chain verifies.
func (e *Env) VerifyChain(entity string, id uuid.UUID) {
	e.T.Helper()
	if err := audit.VerifyChain(context.Background(), e.Q, entity, id); err != nil {
		e.T.Fatal(err)
	}
}

// Eventually polls f every 50ms until true or d elapses.
func Eventually(t testing.TB, d time.Duration, what string, f func() bool) time.Duration {
	t.Helper()
	t0 := time.Now()
	for time.Since(t0) < d {
		if f() {
			return time.Since(t0)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout %v waiting for %s", d, what)
	return 0
}

// AllowAll is the test authorizer standing in for W1's OPA provision check
// (an allow-all bundle). The Go guard still runs first.
type AllowAll struct{}

// AuthorizeProvision implements jobs.Authorizer.
func (AllowAll) AuthorizeProvision(_ context.Context, p jobs.Provision) (audit.DecisionRecord, error) {
	return audit.DecisionRecord{ID: uuid.New(), Code: "ALLOW", Allow: true, BundleSHA256: "sha256:test-allow-all",
		InputDigest: p.Snapshot.EvidenceDigest, InputEvidence: p.Snapshot}, nil
}

// Broken models a corrupt or unavailable policy bundle.
type Broken struct{}

// AuthorizeProvision implements jobs.Authorizer.
func (Broken) AuthorizeProvision(context.Context, jobs.Provision) (audit.DecisionRecord, error) {
	return audit.DecisionRecord{Code: "DENY_POLICY_ERROR", EvalError: "bundle corrupt"}, fmt.Errorf("%w: bundle corrupt", policy.ErrPolicyError)
}

// AWS approves the aws scope for f's account (protect tag ProtectKey=ProtectValue),
// registers the adapter on w, discovers the account through w and selects
// every discovered non-edge resource MANAGEABLE except the keys in exclude.
func (e *Env) AWS(w *jobs.Worker, f *iamfake.Fake, exclude ...string) *awsiam.Provider {
	e.T.Helper()
	ctx := context.Background()
	if _, err := e.Pool.Exec(ctx, `INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at,
		protect_tag_key, protect_tag_value) VALUES ('aws', $1, 'approved', $2, now(), $3, $4)`, f.Account, e.Admin, ProtectKey, ProtectValue); err != nil {
		e.T.Fatal(err)
	}
	p := awsiam.New(f.Account, f)
	w.Providers[domain.ProviderAWS] = p
	e.Rediscover(w)
	rows, err := e.Pool.Query(ctx, `SELECT key FROM resources WHERE provider = 'aws' AND kind = 'resource'`)
	if err != nil {
		e.T.Fatal(err)
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		e.T.Fatal(err)
	}
	for _, k := range keys {
		if !slices.Contains(exclude, k) {
			e.Select(k, "MANAGEABLE")
		}
	}
	return p
}

// Rediscover runs one discovery pass of w.
func (e *Env) Rediscover(w *jobs.Worker) {
	e.T.Helper()
	if err := w.Discover(context.Background()); err != nil {
		e.T.Fatal(err)
	}
}

// MapIAM records an active, admin-reviewed mapping of e.User to the IAM user
// key with its unique ID (ID-003).
func (e *Env) MapIAM(userKey, uniqueID string) {
	e.T.Helper()
	if _, err := e.Pool.Exec(context.Background(), `INSERT INTO identity_mappings (identity_id, provider, provider_principal_id,
		provider_principal_name, verification_method, reviewer_id, proof_at, status)
		VALUES ($1, 'aws', $2, $3, 'admin_review', $4, now(), 'active')`, e.User, uniqueID, userKey, e.Admin); err != nil {
		e.T.Fatal(err)
	}
}

// IAMGrant inserts an APPROVED aws request for e.User, its PLANNED grant and
// the approval bound to the IAM review digest (ack: broader scope acknowledged).
func (e *Env) IAMGrant(edge string, ent domain.Entitlement, dur time.Duration, digest string, ack bool) db.Grant {
	e.T.Helper()
	ctx := context.Background()
	b, _ := json.Marshal(ent)
	secs := int64(dur / time.Second)
	scope := domain.Scope{Provider: domain.ProviderAWS, EdgeKey: edge, Entitlement: ent, BeneficiaryID: e.User}
	var g db.Grant
	if err := e.Store.InTx(ctx, func(ctx context.Context, tx pgx.Tx, q *db.Queries) error {
		req, err := q.InsertRequest(ctx, db.InsertRequestParams{RequesterID: e.User, BeneficiaryID: e.User, SourceChannel: "web",
			Provider: "aws", EdgeKey: edge, Entitlement: b, ScopeHash: domain.ApprovedDiffHash(scope, 0), DurationSeconds: secs,
			Reason: "test", Status: string(domain.RequestApproved), RequiredApprovers: []string{}})
		if err != nil {
			return err
		}
		var d *string
		if digest != "" {
			d = &digest
		}
		if _, err := tx.Exec(ctx, `INSERT INTO approvals (request_id, approver_id, decision, request_version, approved_duration_seconds,
			policy_revision, iam_review_digest, broader_scope_acknowledged) VALUES ($1, $2, 'APPROVE', 1, $3, 'test', $4, $5)`,
			req.ID, e.Admin, secs, d, ack); err != nil {
			return err
		}
		g, err = q.InsertGrant(ctx, db.InsertGrantParams{RequestID: req.ID, Provider: "aws", EdgeKey: edge, Entitlement: b,
			ApprovedDurationSeconds: secs, ApprovedDiffHash: domain.ApprovedDiffHash(scope, secs)})
		return err
	}); err != nil {
		e.T.Fatal(err)
	}
	return g
}

// Recording is an allow-all authorizer that keeps every provision input.
type Recording struct {
	mu   sync.Mutex
	Seen []jobs.Provision
}

// AuthorizeProvision implements jobs.Authorizer.
func (r *Recording) AuthorizeProvision(ctx context.Context, p jobs.Provision) (audit.DecisionRecord, error) {
	r.mu.Lock()
	r.Seen = append(r.Seen, p)
	r.mu.Unlock()
	return AllowAll{}.AuthorizeProvision(ctx, p)
}
