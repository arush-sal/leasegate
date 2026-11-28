package api

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

func isGitHub(provider string) bool { return provider == "github" }

type githubWarning struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}
type githubRepoPermission struct {
	RepoKey    string `json:"repo_key"`
	FullName   string `json:"full_name"`
	Permission string `json:"permission"`
}
type githubReview struct {
	Kind               string                 `json:"kind"`
	OrgKey             string                 `json:"org_key"`
	OrgLogin           string                 `json:"org_login"`
	UserID             int64                  `json:"user_id"`
	UserLogin          string                 `json:"user_login,omitempty"`
	Permission         string                 `json:"permission"`
	RequestedRepos     []githubRepoPermission `json:"requested_repos"`
	TeamKey            string                 `json:"team_key,omitempty"`
	TeamSlug           string                 `json:"team_slug,omitempty"`
	ComputedScope      []githubRepoPermission `json:"computed_scope"`
	TempTeamSlug       string                 `json:"temp_team_slug,omitempty"`
	InvitationExpected bool                   `json:"invitation_expected"`
	Warnings           []githubWarning        `json:"warnings"`
	RequiresAck        bool                   `json:"requires_ack"`
	Digest             string                 `json:"digest"`
	// TeamScopeDigest (existing team only) is what the approval records: the
	// worker refuses any mutation once the live team scope differs (Codex P4 H1).
	TeamScopeDigest string `json:"-"`
}
type githubResource struct{ ids, meta map[string]string }
type githubEvidence struct {
	edge             github.Edge
	config           github.OrgConfig
	principal, login string
	orgIDs, orgMeta  map[string]string
	resources        map[string]githubResource
}

// githubCheck uses discovery only. No org invitation, adoption or provider write
// is reachable from the API. All checks run again at approval.
func (s *server) githubCheck(ctx context.Context, q *db.Queries, key string, ent domain.Entitlement, ben uuid.UUID) (githubReview, error) {
	e, err := github.ParseEdgeKey(key)
	if err != nil {
		return githubReview{}, badf("invalid GitHub edge key")
	}
	if err := github.CheckEntitlement(e, ent); err != nil {
		return githubReview{}, badf("entitlement: %v", err)
	}
	sc, err := q.ApprovedScope(ctx, db.ApprovedScopeParams{Provider: "github", ScopeKey: github.OrgKey(e.Org)})
	if errors.Is(err, pgx.ErrNoRows) {
		return githubReview{}, outOfScope("GitHub org is not approved")
	}
	if err != nil {
		return githubReview{}, err
	}
	var cfg github.OrgConfig
	if err := json.Unmarshal(sc.GithubConfig, &cfg); err != nil {
		return githubReview{}, err
	}
	if err := cfg.Validate(); err != nil {
		return githubReview{}, outOfScope("invalid GitHub org configuration")
	}
	m, err := q.ActiveMapping(ctx, db.ActiveMappingParams{IdentityID: ben, Provider: "github"})
	if errors.Is(err, pgx.ErrNoRows) {
		return githubReview{}, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "beneficiary has no active GitHub link")
	}
	if err != nil {
		return githubReview{}, err
	}
	rows, err := q.GitHubResources(ctx)
	if err != nil {
		return githubReview{}, err
	}
	f := githubEvidence{edge: e, config: cfg, principal: m.ProviderPrincipalID, resources: map[string]githubResource{}}
	if m.ProviderPrincipalName != nil {
		f.login = *m.ProviderPrincipalName
	}
	for _, row := range rows {
		var r githubResource
		if err := json.Unmarshal(row.ProviderIds, &r.ids); err != nil {
			return githubReview{}, err
		}
		if err := json.Unmarshal(row.Metadata, &r.meta); err != nil {
			return githubReview{}, err
		}
		f.resources[row.Key] = r
	}
	org, ok := f.resources[github.OrgKey(e.Org)]
	if !ok {
		return githubReview{}, outOfScope("GitHub org is not discovered")
	}
	f.orgIDs, f.orgMeta = org.ids, org.meta
	rv, err := buildGitHubReview(f, ent)
	if err != nil || e.Kind != github.EdgeTeamMember {
		return rv, err
	}
	// TF-001: joining an existing team reaches every repository in its computed scope, not only the requested
	// ones, so each needs fresh CONFIRMED_NON_TF evidence (the guard only sees the team edge's parents).
	g, err := guard.New(postgres.NewGuardStore(q), s.d.EvidenceTTL, nil)
	if err != nil {
		return githubReview{}, err
	}
	keys := make([]string, 0, len(rv.ComputedScope))
	for _, r := range rv.ComputedScope {
		keys = append(keys, r.RepoKey)
	}
	if err := g.CheckResources(ctx, keys); err != nil {
		return githubReview{}, err
	}
	return rv, nil
}

// memberIDs returns verified membership evidence. Missing or malformed metadata
// is unknown, never proof of membership.
func memberIDs(meta map[string]string) ([]int64, bool) {
	var ids []int64
	err := json.Unmarshal([]byte(meta[github.MetaMemberIDs]), &ids)
	return ids, err == nil && ids != nil
}
func containsGitHubID(raw string, id int64) bool {
	var ids []int64
	return json.Unmarshal([]byte(raw), &ids) == nil && slices.Contains(ids, id)
}

func buildGitHubReview(f githubEvidence, ent domain.Entitlement) (githubReview, error) {
	e := f.edge
	var zero githubReview
	if err := github.CheckEntitlement(e, ent); err != nil {
		return zero, badf("entitlement: %v", err)
	}
	if f.principal != strconv.FormatInt(e.User, 10) {
		return zero, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "edge user is not the beneficiary's linked GitHub user")
	}
	rv := githubReview{Kind: ent.Kind, OrgKey: github.OrgKey(e.Org), OrgLogin: f.orgIDs[github.IDLogin], UserID: e.User, UserLogin: f.login, Permission: ent.Permission,
		RequestedRepos: []githubRepoPermission{}, ComputedScope: []githubRepoPermission{}, Warnings: []githubWarning{}}
	warn := func(code, detail string) { rv.Warnings = append(rv.Warnings, githubWarning{code, detail}) }
	members, verified := memberIDs(f.orgMeta)
	member := verified && slices.Contains(members, e.User)
	if !verified {
		warn("ORG_MEMBERSHIP_UNVERIFIED", "org membership could not be verified from discovery")
	}
	if !member {
		if e.Kind != github.EdgeCollaborator || !f.config.AllowOutsideCollaborators {
			return zero, errf(http.StatusForbidden, domain.ErrCodeExternalPrerequisite, "active org membership is required; LeaseGate never sends org invitations")
		}
		rv.InvitationExpected = true
		warn("OUTSIDE_COLLABORATOR_INVITATION", "a repository invitation must be accepted before access is active")
	}
	if e.Kind == github.EdgeTempTeamMember {
		if !f.config.AllowTempTeams {
			return zero, outOfScope("temporary teams are disabled")
		}
		rv.TempTeamSlug = github.TempTeamSlug(e.Repo, e.Permission)
		for key, r := range f.resources {
			org, _, err := github.ParseTeamKey(key)
			if err == nil && org == e.Org && r.meta[github.MetaTeamSlug] == rv.TempTeamSlug && r.meta[github.MetaIDPSynced] != "false" {
				return zero, outOfScope("temporary team is IdP synced or its sync status is unknown")
			}
		}
		warn("TEMP_TEAM_CREATION", "a broker temporary team may be created or shared")
	}
	repo := func(key, perm string) (githubRepoPermission, error) {
		org, id, err := github.ParseRepoKey(key)
		r, ok := f.resources[key]
		if err != nil || org != e.Org || !ok {
			return githubRepoPermission{}, outOfScope("repository is not discovered in the org")
		}
		if !github.ValidPermission(perm) || !f.config.Allows(id, perm) {
			return githubRepoPermission{}, outOfScope("repository permission is not allowlisted")
		}
		return githubRepoPermission{key, r.ids[github.IDName], perm}, nil
	}
	if e.Kind == github.EdgeTeamMember {
		rv.TeamKey = github.TeamKey(e.Org, e.Team)
		team, ok := f.resources[rv.TeamKey]
		if !ok {
			return zero, outOfScope("team is not discovered in the org")
		}
		rv.TeamSlug = team.meta[github.MetaTeamSlug]
		if team.meta[github.MetaIDPSynced] != "false" {
			return zero, outOfScope("team is IdP synced or its sync status is unknown")
		}
		if team.meta[github.MetaBrokerCreated] == "true" || strings.HasPrefix(rv.TeamSlug, github.TempTeamSlugPrefix) {
			return zero, outOfScope("team is a broker temporary team; request temporary team access instead")
		}
		rv.TeamScopeDigest = github.TeamScopeDigest(team.meta[github.MetaComputedRepos])
		var computed []struct {
			RepoID     int64  `json:"repo_id"`
			Permission string `json:"permission"`
		}
		if err := json.Unmarshal([]byte(team.meta[github.MetaComputedRepos]), &computed); err != nil {
			return zero, outOfScope("team scope is unverified")
		}
		seen := map[string]bool{}
		for _, c := range computed {
			key := github.RepoKey(e.Org, c.RepoID)
			if seen[key] {
				return zero, outOfScope("team scope has duplicate repositories")
			}
			seen[key] = true
			r, err := repo(key, c.Permission)
			if err != nil {
				return zero, err
			}
			rv.ComputedScope = append(rv.ComputedScope, r)
			if !slices.Contains(ent.GitHub.Repos, key) {
				rv.RequiresAck = true
			}
		}
		for _, key := range ent.GitHub.Repos {
			idx := slices.IndexFunc(rv.ComputedScope, func(r githubRepoPermission) bool { return r.RepoKey == key })
			if idx < 0 {
				return zero, outOfScope("requested repository is not reachable through the team")
			}
			rv.RequestedRepos = append(rv.RequestedRepos, rv.ComputedScope[idx])
		}
		if rv.RequiresAck {
			warn("TEAM_EXTRA_REPOS", "team membership reaches repositories beyond the requested repositories")
		}
	} else {
		key := github.RepoKey(e.Org, e.Repo)
		r, err := repo(key, ent.Permission)
		if err != nil {
			return zero, err
		}
		rv.RequestedRepos = append(rv.RequestedRepos, r)
		if containsGitHubID(f.resources[key].meta[github.MetaPendingInvitees], e.User) {
			warn("PENDING_INVITATION_EXISTS", "discovery found a pending repository invitation; it is never claimed")
		}
	}
	if githubEffectiveAccess(f, rv.RequestedRepos) {
		warn("EFFECTIVE_ACCESS_EXISTS", "discovery found existing access; preexisting access is never claimed")
	}
	// Sort all sets so ordering of discovery or requested repos cannot alter a digest.
	cmp := func(a, b githubRepoPermission) int {
		if a.RepoKey < b.RepoKey {
			return -1
		}
		if a.RepoKey > b.RepoKey {
			return 1
		}
		return 0
	}
	slices.SortFunc(rv.RequestedRepos, cmp)
	slices.SortFunc(rv.ComputedScope, cmp)
	b, err := json.Marshal(rv, json.Deterministic(true))
	if err != nil {
		return zero, err
	}
	rv.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	return rv, nil
}

// githubEffectiveAccess includes direct edges and active memberships in teams
// that reach a requested repo, including the ancestor scope discovery computed.
func githubEffectiveAccess(f githubEvidence, requested []githubRepoPermission) bool {
	if _, ok := f.resources[f.edge.Key()]; ok {
		return true
	}
	for key, r := range f.resources {
		e, err := github.ParseEdgeKey(key)
		if err != nil || e.Org != f.edge.Org || e.User != f.edge.User {
			continue
		}
		if e.Kind == github.EdgeCollaborator {
			if slices.ContainsFunc(requested, func(r githubRepoPermission) bool { return r.RepoKey == github.RepoKey(e.Org, e.Repo) }) {
				return true
			}
		} else if e.Kind == github.EdgeTeamMember && r.meta[github.MetaTeamMemberState] == "active" {
			team := f.resources[github.TeamKey(e.Org, e.Team)]
			var computed []struct {
				RepoID int64 `json:"repo_id"`
			}
			if json.Unmarshal([]byte(team.meta[github.MetaComputedRepos]), &computed) != nil {
				continue
			}
			for _, c := range computed {
				if slices.ContainsFunc(requested, func(r githubRepoPermission) bool { return r.RepoKey == github.RepoKey(e.Org, c.RepoID) }) {
					return true
				}
			}
		}
	}
	return false
}
