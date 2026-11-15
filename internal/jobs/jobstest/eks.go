package jobstest

import (
	"context"
	"encoding/json/v2"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/eks/ekfake"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// deriveParents mirrors cmd/leasegate: IAM, EKS, then GitHub key grammar.
func deriveParents(edgeKey string) ([]string, bool) {
	if p, ok := awsiam.DeriveParents(edgeKey); ok {
		return p, true
	}
	if p, ok := eks.DeriveParents(edgeKey); ok {
		return p, true
	}
	return github.DeriveParents(edgeKey)
}

// EKS approves the cluster scope (protect tag ProtectKey=ProtectValue, the
// allowlist cfg), registers the adapter for f's region on w, discovers
// through w and selects every discovered eks non-edge resource MANAGEABLE
// except the keys in exclude.
func (e *Env) EKS(w *jobs.Worker, f *ekfake.Fake, account, region, cluster string, cfg eks.ClusterConfig, exclude ...string) *eks.Provider {
	e.T.Helper()
	ctx := context.Background()
	b, _ := json.Marshal(cfg)
	if _, err := e.Pool.Exec(ctx, `INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at,
		protect_tag_key, protect_tag_value, eks_config) VALUES ('eks', $1, 'approved', $2, now(), $3, $4, $5)`,
		eks.ClusterKey(account, region, cluster), e.Admin, ProtectKey, ProtectValue, b); err != nil {
		e.T.Fatal(err)
	}
	p := eks.New(account, region, f)
	w.Providers[domain.ProviderEKS] = p
	e.Rediscover(w)
	e.SelectAll("eks", exclude...)
	return p
}

// SelectAll selects every discovered non-edge resource of provider
// MANAGEABLE except the keys in exclude (which stay unselected).
func (e *Env) SelectAll(provider string, exclude ...string) {
	e.T.Helper()
	rows, err := e.Pool.Query(context.Background(), `SELECT key FROM resources r WHERE provider = $1 AND kind = 'resource'
		AND NOT EXISTS (SELECT 1 FROM protected_resources p WHERE p.resource_id = r.id AND p.admin_selection IS NOT NULL)`, provider)
	if err != nil {
		e.T.Fatal(err)
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		e.T.Fatal(err)
	}
	for _, k := range keys {
		skip := false
		for _, x := range exclude {
			skip = skip || x == k
		}
		if !skip {
			e.Select(k, "MANAGEABLE")
		}
	}
}

// EKSGrant inserts an APPROVED eks request for e.User and its PLANNED grant.
func (e *Env) EKSGrant(edge string, ent domain.Entitlement, dur time.Duration) db.Grant {
	e.T.Helper()
	b, _ := json.Marshal(ent)
	secs := int64(dur / time.Second)
	scope := domain.Scope{Provider: domain.ProviderEKS, EdgeKey: edge, Entitlement: ent, BeneficiaryID: e.User}
	var g db.Grant
	if err := e.Store.InTx(context.Background(), func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		req, err := q.InsertRequest(ctx, db.InsertRequestParams{RequesterID: e.User, BeneficiaryID: e.User, SourceChannel: "web",
			Provider: "eks", EdgeKey: edge, Entitlement: b, ScopeHash: domain.ApprovedDiffHash(scope, 0), DurationSeconds: secs,
			Reason: "test", Status: string(domain.RequestApproved), RequiredApprovers: []string{}})
		if err != nil {
			return err
		}
		g, err = q.InsertGrant(ctx, db.InsertGrantParams{RequestID: req.ID, Provider: "eks", EdgeKey: edge, Entitlement: b,
			ApprovedDurationSeconds: secs, ApprovedDiffHash: domain.ApprovedDiffHash(scope, secs)})
		return err
	}); err != nil {
		e.T.Fatal(err)
	}
	return g
}
