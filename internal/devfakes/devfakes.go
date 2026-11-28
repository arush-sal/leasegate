// Package devfakes wires the in-process AWS IAM (iamfake), EKS (ekfake) and
// GitHub (ghfake) fakes into the worker for LEASEGATE_PROVIDERS_MODE=fake
// (config: dev only), seeded with a fixed dev world, and seeds the database
// so make dev can request, approve, apply, verify, expire and revoke on every
// provider with no sandbox and no admin clicks. DEV ONLY: nothing here talks
// to AWS, GitHub, Slack or Jira.
//
// ponytail: fake state is in worker memory. Restarting the worker resets the
// fake worlds, so grants that were ACTIVE before a restart show drift; run
// scripts/dev.sh down for a clean slate.
package devfakes

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/service/eks/types"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/awsiam/iamfake"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/eks/ekfake"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/providers/github/ghfake"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// The dev world.
const (
	Account       = "111122223333"
	Region        = "us-east-1"
	Cluster       = "dev-cluster"  // API mode, one preexisting (not ours) entry
	ProdCluster   = "prod-cluster" // tag-protected
	Org           = "acme-dev"
	ProtectKey    = "leasegate-protect"
	ProtectValue  = "true"
	SlackTeam     = "TLGDEV"
	ViewPolicyARN = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
	EditPolicyARN = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"
	// GitHub repo tags are topics ("topic:<t>"); a repo with this topic is protected.
	githubProtectKey = github.TagTopicPrefix + ProtectKey
	seedIssuer       = "leasegate-dev-seed" // tests/fixtures/dev/seed.sql's non-loginable seed admin
)

// User is one dev login (Dex static password in deploy/compose/dex/config.yaml)
// and its external identities in the fakes.
type User struct {
	Name, Email, DexUserID string
	Requester              bool // gets aws/github/slack/jira mappings
}

// Users are the dev logins; DexUserID must match deploy/compose/dex/config.yaml.
var Users = []User{
	{"alice", "alice@example.com", "6d1b5a0e-6c0f-4a6e-9c1d-0a1b2c3d4e01", true},
	{"bob", "bob@example.com", "6d1b5a0e-6c0f-4a6e-9c1d-0a1b2c3d4e02", true},
	{"carol", "carol@example.com", "6d1b5a0e-6c0f-4a6e-9c1d-0a1b2c3d4e03", false},
}

// IAMUser is the dev IAM user name of a login (alice -> alice-dev).
func IAMUser(name string) string { return name + "-dev" }

// SlackUser is the Slack principal of a login (alice -> TLGDEV:UALICE).
func SlackUser(name string) string { return SlackTeam + ":U" + upper(name) }

// JiraUser is the Jira account id of a login (alice -> jira-alice).
func JiraUser(name string) string { return "jira-" + name }

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

// CatalogFS holds data/catalog.json: dev catalog items (Slack and Jira intake
// request catalog ids) that serve appends to the bundle catalog in fake mode.
//
//go:embed data/catalog.json
var CatalogFS embed.FS

// Fakes are the running fake worlds.
type Fakes struct {
	IAM    *iamfake.Fake
	EKS    *ekfake.Fake
	GitHub *ghfake.Fake
	OrgID  int64
	inst   int64
	iamIDs map[string]string // login -> IAM unique id
	ghIDs  map[string]int64  // login -> GitHub user id
	stop   func()
}

// Start builds and seeds the fake worlds (GitHub listens on a loopback port).
// The Add* order is fixed, so ids are the same on every start.
func Start() (*Fakes, error) {
	gh, stop, err := ghfake.Start()
	if err != nil {
		return nil, err
	}
	f := &Fakes{IAM: iamfake.New(Account), EKS: ekfake.New(Account, Region), GitHub: gh, stop: stop,
		iamIDs: map[string]string{}, ghIDs: map[string]int64{}}

	// IAM: requester users, groups, managed policies (one tag-protected), roles (one tag-protected).
	for _, u := range Users {
		if u.Requester {
			f.iamIDs[u.Name] = f.IAM.AddUser(IAMUser(u.Name), nil).ID
		}
	}
	readOnly := f.IAM.AddPolicy("DevReadOnly", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":"*"}]}`, false)
	breakGlass := f.IAM.AddPolicy("ProdBreakGlass", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`, false)
	f.IAM.AddGroup("Developers")
	f.IAM.AddGroup("Oncall")
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + Account + `:root"},"Action":"sts:AssumeRole"}]}`
	f.IAM.AddRole("DevDeploy", "/", trust, 3600)
	tf := f.IAM.AddRole("TerraformAdmin", "/", trust, 3600)
	f.IAM.Mutate(func(s *iamfake.State) {
		s.Groups["Developers"].Attached = []string{readOnly.ARN}
		s.Policies[breakGlass.ARN].Tags = map[string]string{ProtectKey: ProtectValue}
		s.Roles[tf.Name].Tags = map[string]string{ProtectKey: ProtectValue}
	})

	// EKS: an API-mode cluster with a preexisting entry, and a protected one.
	f.EKS.AddCluster(Cluster, eks.AuthModeAPI, nil)
	deploy := "arn:aws:iam::" + Account + ":role/DevDeploy"
	f.EKS.AddEntry(Cluster, deploy, eks.EntryTypeStandard, map[string]string{"team": "platform"})
	f.EKS.Associate(Cluster, deploy, ViewPolicyARN, types.AccessScope{Type: types.AccessScopeTypeCluster})
	f.EKS.AddCluster(ProdCluster, eks.AuthModeAPI, map[string]string{ProtectKey: ProtectValue})

	// GitHub: one org, alice and bob members, repos (one protected by topic), teams (one IdP-synced).
	f.OrgID, f.inst = gh.AddOrg(Org)
	for _, u := range Users {
		if u.Requester {
			f.ghIDs[u.Name] = gh.AddUser(u.Name, f.OrgID)
		}
	}
	gh.AddRepo(f.OrgID, "api", nil, nil)
	web := gh.AddRepo(f.OrgID, "web", nil, nil)
	gh.AddRepo(f.OrgID, "infra", []string{ProtectKey}, nil)
	devs := gh.AddTeam(f.OrgID, "devs", 0)
	sso := gh.AddTeam(f.OrgID, "sso-admins", 0)
	gh.Mutate(func(s *ghfake.State) {
		s.Teams[devs].Repos[web] = "read"
		s.Teams[sso].Synced = true
	})
	return f, nil
}

// Close stops the GitHub fake's server.
func (f *Fakes) Close() { f.stop() }

// Register adds the aws, eks and github adapters over the fakes to reg.
func (f *Fakes) Register(reg providers.Registry, q *db.Queries) {
	reg[domain.ProviderAWS] = awsiam.New(Account, f.IAM)
	reg[domain.ProviderEKS] = eks.New(Account, Region, f.EKS)
	reg[domain.ProviderGitHub] = github.New(github.NewClient(ghfake.AppID, f.GitHub.Key, f.GitHub.URL, jobs.GitHubInstallation(q)))
}

// DexSubject is the sub Dex issues for a static password user: base64url
// (no padding) of the IDTokenSubject protobuf {1: user id, 2: connector id}.
// Both are short fixtures (< 128 bytes), so each length is a one-byte varint.
func DexSubject(userID, connector string) string {
	if len(userID) > 127 || len(connector) > 127 {
		panic("devfakes: Dex subject field too long")
	}
	b := []byte{0x0a, byte(len(userID))} //nolint:gosec // G115: bounded above
	b = append(b, userID...)
	b = append(b, 0x12, byte(len(connector))) //nolint:gosec // G115: bounded above
	b = append(b, connector...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Seed makes the dev world usable with no admin clicks, idempotently: the
// dev logins' identities (as Dex will name them under issuer), approved
// scopes (aws account, both clusters with an allowlist, the github org),
// one discovery pass through w, MANAGEABLE selections for every discovered
// resource not yet selected (tag-protected ones stay protected: the tag
// wins), and active aws, github, slack and jira mappings for alice and bob.
// Admin changes made later (revoked scopes, exclusions) are kept.
func (f *Fakes) Seed(ctx context.Context, pool db.DBTX, w *jobs.Worker, issuer string) error {
	q := db.New(pool)
	var admin string
	if err := pool.QueryRow(ctx, `WITH ins AS (INSERT INTO identities (issuer, subject, connector_id, email, status)
		VALUES ($1, 'seed-admin', 'seed', 'seed-admin@example.com', 'disabled') ON CONFLICT (issuer, subject) DO NOTHING RETURNING id)
		SELECT id::text FROM ins UNION ALL SELECT id::text FROM identities WHERE issuer = $1 AND subject = 'seed-admin'`, seedIssuer).Scan(&admin); err != nil {
		return fmt.Errorf("seed admin: %w", err)
	}
	ids := map[string]string{}
	for _, u := range Users {
		up := u.DexUserID
		id, err := q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: issuer, Subject: DexSubject(u.DexUserID, "local"),
			UpstreamSubject: &up, ConnectorID: "local", Email: u.Email})
		if err != nil {
			return fmt.Errorf("identity %s: %w", u.Name, err)
		}
		ids[u.Name] = id.ID.String()
	}

	ekCfg, _ := json.Marshal(eks.ClusterConfig{AllowedPolicyARNs: []string{ViewPolicyARN, EditPolicyARN},
		AllowedNamespaces: []string{"team-a", "team-b"}, AllowClusterScope: true})
	ghCfg, _ := json.Marshal(github.OrgConfig{AllowedPermissions: []string{"read", "triage", "write"}, AllowTempTeams: true})
	inst := strconv.FormatInt(f.inst, 10)
	scopes := []struct {
		provider, key string
		external      *string
		protectKey    string
		eksCfg, ghCfg []byte
	}{
		{"aws", Account, nil, ProtectKey, nil, nil},
		{"eks", eks.ClusterKey(Account, Region, Cluster), nil, ProtectKey, ekCfg, nil},
		{"eks", eks.ClusterKey(Account, Region, ProdCluster), nil, ProtectKey, ekCfg, nil},
		{"github", github.OrgKey(f.OrgID), &inst, githubProtectKey, nil, ghCfg},
	}
	for _, s := range scopes {
		// A pending row (GitHub installation discovery) is approved; anything an admin decided is kept.
		if _, err := pool.Exec(ctx, `INSERT INTO approved_provider_scopes (provider, scope_key, external_id, status, approved_by,
			approved_at, protect_tag_key, protect_tag_value, eks_config, github_config)
			VALUES ($1, $2, $3, 'approved', $4, now(), $5, $6, $7, $8)
			ON CONFLICT (provider, scope_key) DO UPDATE SET status = 'approved', external_id = EXCLUDED.external_id,
			  approved_by = EXCLUDED.approved_by, approved_at = now(), protect_tag_key = EXCLUDED.protect_tag_key,
			  protect_tag_value = EXCLUDED.protect_tag_value, eks_config = EXCLUDED.eks_config,
			  github_config = EXCLUDED.github_config, updated_at = now()
			WHERE approved_provider_scopes.status = 'pending'`,
			s.provider, s.key, s.external, admin, s.protectKey, ProtectValue, s.eksCfg, s.ghCfg); err != nil {
			return fmt.Errorf("scope %s/%s: %w", s.provider, s.key, err)
		}
	}
	if err := w.Discover(ctx); err != nil {
		return fmt.Errorf("discover: %w", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE protected_resources p SET admin_selection = 'MANAGEABLE', selected_by = $1,
		selection_reason = 'dev fakes seed', selected_at = now(), updated_at = now()
		FROM resources r WHERE p.resource_id = r.id AND r.provider IN ('aws', 'eks', 'github') AND p.admin_selection IS NULL`, admin); err != nil {
		return fmt.Errorf("select: %w", err)
	}

	for _, u := range Users {
		if !u.Requester {
			continue
		}
		gh := strconv.FormatInt(f.ghIDs[u.Name], 10)
		for _, m := range [][4]string{
			{"aws", f.iamIDs[u.Name], awsiam.UserKey(Account, IAMUser(u.Name)), "admin_review"},
			{"github", gh, u.Name, github.VerificationOAuth},
			{"slack", SlackUser(u.Name), "", "admin_review"},
			{"jira", JiraUser(u.Name), "", "admin_review"},
		} {
			// ON CONFLICT DO NOTHING: an existing active mapping (either side) is kept.
			if _, err := pool.Exec(ctx, `INSERT INTO identity_mappings (identity_id, provider, provider_principal_id,
				provider_principal_name, verification_method, reviewer_id, proof_at, status)
				VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, now(), 'active') ON CONFLICT DO NOTHING`,
				ids[u.Name], m[0], m[1], m[2], m[3], admin); err != nil {
				return fmt.Errorf("mapping %s/%s: %w", u.Name, m[0], err)
			}
		}
	}
	return nil
}

// Capture is the dev-only Slack and Jira API stand-in the worker's sinks
// post to (LEASEGATE_SLACK_ENDPOINT / LEASEGATE_JIRA_BASE_URL on the worker's
// metrics address): it logs path and body (notifications carry no secrets;
// headers are not logged) and answers {"ok":true}.
func Capture(log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		log.Info("dev capture", "path", r.URL.Path, "body", string(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
}
