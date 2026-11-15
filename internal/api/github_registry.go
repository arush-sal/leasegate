package api

import (
	"encoding/json/v2"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

type githubRepoView struct {
	Key     string   `json:"repo_key"`
	ID      int64    `json:"repo_id"`
	Name    string   `json:"full_name"`
	Allowed []string `json:"allowed_permissions"`
}
type githubTeamView struct {
	Key       string                 `json:"team_key"`
	ID        int64                  `json:"team_id"`
	Slug      string                 `json:"slug"`
	IDPSynced bool                   `json:"idp_synced"`
	Computed  []githubRepoPermission `json:"computed_repos"`
}
type githubOrgView struct {
	ScopeID uuid.UUID        `json:"scope_id"`
	Key     string           `json:"org_key"`
	ID      int64            `json:"org_id"`
	Login   string           `json:"login"`
	Status  string           `json:"status"`
	Config  github.OrgConfig `json:"config"`
	Repos   []githubRepoView `json:"repos"`
	Teams   []githubTeamView `json:"teams"`
	UserID  *int64           `json:"github_user_id"`
	Member  *bool            `json:"org_member"`
}

// Pending orgs have no approved config; keep them in an additive collection
// rather than returning an invalid GitHubOrgConfig in the approved items.
type githubPendingOrgView struct {
	ScopeID        uuid.UUID `json:"scope_id"`
	Key            string    `json:"org_key"`
	ID             int64     `json:"org_id"`
	Login          string    `json:"login"`
	InstallationID *string   `json:"installation_id"`
}

func (s *server) listGitHubOrgs(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	ben, err := readBeneficiary(r, p)
	if err != nil {
		return err
	}
	q := db.New(s.d.Store.Pool)
	ctx := r.Context()
	bp := p
	bp.IdentityID = ben
	link, err := githubLinkStatus(ctx, q, bp)
	if err != nil {
		return err
	}
	scopes, err := q.GitHubScopes(ctx, p.Has(domain.RoleAdmin))
	if err != nil {
		return err
	}
	rows, err := q.GitHubResources(ctx)
	if err != nil {
		return err
	}
	resources := map[string]githubResource{}
	for _, row := range rows {
		var res githubResource
		if err := json.Unmarshal(row.ProviderIds, &res.ids); err != nil {
			return err
		}
		if err := json.Unmarshal(row.Metadata, &res.meta); err != nil {
			return err
		}
		resources[row.Key] = res
	}
	items := []githubOrgView{}
	pending := []githubPendingOrgView{}
	for _, sc := range scopes {
		orgID, err := github.ParseOrgKey(sc.ScopeKey)
		if err != nil {
			continue
		}
		org := resources[sc.ScopeKey]
		if sc.Status != "approved" {
			pending = append(pending, githubPendingOrgView{sc.ID, sc.ScopeKey, orgID, org.ids[github.IDLogin], sc.ExternalID})
			continue
		}
		v := githubOrgView{ScopeID: sc.ID, Key: sc.ScopeKey, ID: orgID, Login: org.ids[github.IDLogin], Status: sc.Status, Repos: []githubRepoView{}, Teams: []githubTeamView{}, UserID: link.UserID}
		if len(sc.GithubConfig) > 0 {
			if err := json.Unmarshal(sc.GithubConfig, &v.Config); err != nil {
				return err
			}
		}
		v.Config.AllowedPermissions = nonNil(v.Config.AllowedPermissions)
		if link.UserID != nil {
			if ids, ok := memberIDs(org.meta); ok {
				member := false
				for _, id := range ids {
					if id == *link.UserID {
						member = true
					}
				}
				v.Member = &member
			}
		}
		if sc.Status == "approved" {
			for _, row := range rows {
				res := resources[row.Key]
				if o, id, err := github.ParseRepoKey(row.Key); err == nil && o == orgID {
					allowed := v.Config.AllowedPermissions
					if ps, ok := v.Config.RepoPermissions[strconv.FormatInt(id, 10)]; ok {
						allowed = ps
					}
					v.Repos = append(v.Repos, githubRepoView{row.Key, id, res.ids[github.IDName], nonNil(allowed)})
				}
				if o, id, err := github.ParseTeamKey(row.Key); err == nil && o == orgID {
					team := githubTeamView{Key: row.Key, ID: id, Slug: res.meta[github.MetaTeamSlug], IDPSynced: res.meta[github.MetaIDPSynced] != "false", Computed: []githubRepoPermission{}}
					var computed []struct {
						RepoID     int64  `json:"repo_id"`
						Permission string `json:"permission"`
					}
					if err := json.Unmarshal([]byte(res.meta[github.MetaComputedRepos]), &computed); err == nil {
						for _, c := range computed {
							key := github.RepoKey(orgID, c.RepoID)
							team.Computed = append(team.Computed, githubRepoPermission{key, resources[key].ids[github.IDName], c.Permission})
						}
					}
					v.Teams = append(v.Teams, team)
				}
			}
		}
		items = append(items, v)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "link": link, "pending": pending})
	return nil
}
