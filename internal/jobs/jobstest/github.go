package jobstest

import (
	"context"
	"encoding/json/v2"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/providers/github/ghfake"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// GitHubProvider is the github adapter over f, with installation tokens for
// approved orgs only (jobs.GitHubInstallation), registered on w.
func (e *Env) GitHubProvider(w *jobs.Worker, f *ghfake.Fake) *github.Provider {
	p := github.New(github.NewClient(ghfake.AppID, f.Key, f.URL, jobs.GitHubInstallation(e.Q)))
	w.Providers[domain.ProviderGitHub] = p
	return p
}

// ApproveGitHub approves the org scope as an admin would (B's API): the
// installation id, cfg and protect tag ProtectKey=ProtectValue. A pending
// row from discovery is updated in place.
func (e *Env) ApproveGitHub(org, inst int64, cfg github.OrgConfig) {
	e.T.Helper()
	b, _ := json.Marshal(cfg)
	if _, err := e.Pool.Exec(context.Background(), `INSERT INTO approved_provider_scopes (provider, scope_key, external_id, status,
		approved_by, approved_at, protect_tag_key, protect_tag_value, github_config) VALUES ('github', $1, $2, 'approved', $3, now(), $4, $5, $6)
		ON CONFLICT (provider, scope_key) DO UPDATE SET external_id = EXCLUDED.external_id, status = 'approved',
		approved_by = EXCLUDED.approved_by, approved_at = now(), protect_tag_key = EXCLUDED.protect_tag_key,
		protect_tag_value = EXCLUDED.protect_tag_value, github_config = EXCLUDED.github_config`,
		github.OrgKey(org), strconv.FormatInt(inst, 10), e.Admin, ProtectKey, ProtectValue, b); err != nil {
		e.T.Fatal(err)
	}
}

// GitHub approves the org, registers the adapter over f on w, discovers
// through w and selects every discovered github non-edge resource
// MANAGEABLE except the keys in exclude.
func (e *Env) GitHub(w *jobs.Worker, f *ghfake.Fake, org, inst int64, cfg github.OrgConfig, exclude ...string) *github.Provider {
	e.T.Helper()
	p := e.GitHubProvider(w, f)
	e.ApproveGitHub(org, inst, cfg)
	e.Rediscover(w)
	e.SelectAll("github", exclude...)
	return p
}

// MapGitHub records e.User's active github_oauth mapping to the GitHub user (GH-012).
func (e *Env) MapGitHub(user int64, login string) {
	e.T.Helper()
	if _, err := e.Pool.Exec(context.Background(), `INSERT INTO identity_mappings (identity_id, provider, provider_principal_id,
		provider_principal_name, verification_method, proof_at, status) VALUES ($1, 'github', $2, $3, $4, now(), 'active')`,
		e.User, strconv.FormatInt(user, 10), login, github.VerificationOAuth); err != nil {
		e.T.Fatal(err)
	}
}

// GitHubGrant inserts an APPROVED github request for e.User and its PLANNED grant.
func (e *Env) GitHubGrant(edge string, ent domain.Entitlement, dur time.Duration) db.Grant {
	e.T.Helper()
	b, _ := json.Marshal(ent)
	secs := int64(dur / time.Second)
	scope := domain.Scope{Provider: domain.ProviderGitHub, EdgeKey: edge, Entitlement: ent, BeneficiaryID: e.User}
	var g db.Grant
	if err := e.Store.InTx(context.Background(), func(ctx context.Context, tx pgx.Tx, q *db.Queries) error {
		req, err := q.InsertRequest(ctx, db.InsertRequestParams{RequesterID: e.User, BeneficiaryID: e.User, SourceChannel: "web",
			Provider: "github", EdgeKey: edge, Entitlement: b, ScopeHash: domain.ApprovedDiffHash(scope, 0), DurationSeconds: secs,
			Reason: "test", Status: string(domain.RequestApproved), RequiredApprovers: []string{}})
		if err != nil {
			return err
		}
		// An existing-team approval binds the discovered team scope (as the API does).
		if ge, err := github.ParseEdgeKey(edge); err == nil && ge.Kind == github.EdgeTeamMember {
			var computed string
			if err := tx.QueryRow(ctx, `SELECT metadata->>'computed_repos' FROM resources WHERE key = $1`,
				github.TeamKey(ge.Org, ge.Team)).Scan(&computed); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO approvals (request_id, approver_id, decision, request_version, approved_duration_seconds,
				policy_revision, iam_review_digest, broader_scope_acknowledged) VALUES ($1, $2, 'APPROVE', 1, $3, 'test', $4, true)`,
				req.ID, e.Admin, secs, github.TeamScopeDigest(computed)); err != nil {
				return err
			}
		}
		g, err = q.InsertGrant(ctx, db.InsertGrantParams{RequestID: req.ID, Provider: "github", EdgeKey: edge, Entitlement: b,
			ApprovedDurationSeconds: secs, ApprovedDiffHash: domain.ApprovedDiffHash(scope, secs)})
		return err
	}); err != nil {
		e.T.Fatal(err)
	}
	return g
}
