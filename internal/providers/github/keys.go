// Package github is the GitHub organization, repository and team provider
// (Phase 4, spec 9.4). keys.go is SDK-free and is the frozen cross-workstream
// contract: the canonical key grammar (docs/terraform-ownership.md section 3),
// entitlement kinds and permissions, the per-org config, discovery metadata
// names and drift kinds. Workstream A owns the package; B (API, policy)
// imports these.
//
// Every id in a key is GitHub's immutable numeric database id (org, repo,
// team, user), never a login, name or slug, so a rename or a deleted and
// recreated account never matches an old key. Logins, slugs and node ids are
// stored next to them in resources.provider_ids.
package github

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/arush-sal/leasegate/internal/domain"
)

// ErrInvalidKey is returned for any key outside the grammar.
var ErrInvalidKey = errors.New("github: invalid key")

// ErrInvalidEntitlement is returned for an entitlement or org config outside the rules.
var ErrInvalidEntitlement = errors.New("github: invalid entitlement")

// Requestable entitlement kinds (domain.Entitlement.Kind).
//   - KindCollaborator: direct repository collaborator; Permission is the repo permission.
//   - KindTeamMember: member of an existing team; Permission is PermMember and
//     Entitlement.GitHub.Repos lists the requested repositories (GH-014).
//   - KindTempTeamMember: member of the broker's temporary team for one repo at
//     one permission; Permission equals the key's permission.
const (
	KindCollaborator   = "repository_collaborator"
	KindTeamMember     = "github_team_member"
	KindTempTeamMember = "github_temp_team_member"
	PermMember         = "member"
)

// Permissions are the repository permissions the broker can grant. admin and
// custom repository roles are never grantable (matrix H17 UNVERIFIED).
var Permissions = []string{"read", "triage", "write", "maintain"}

// ValidPermission reports whether p is a grantable repository permission.
func ValidPermission(p string) bool { return slices.Contains(Permissions, p) }

// MaxRequestedRepos limits Entitlement.GitHub.Repos.
const MaxRequestedRepos = 25

// EdgeKind names an edge's shape.
type EdgeKind string

// Edge kinds.
const (
	EdgeCollaborator   EdgeKind = "collab"
	EdgeTeamMember     EdgeKind = "member"
	EdgeTempTeamMember EdgeKind = "temp-team-member"
)

// Edge is a parsed GitHub edge key. Repo is set for collaborator and temp team
// edges, Team for existing-team edges; Permission only for temp team edges.
type Edge struct {
	Kind                  EdgeKind
	Org, Repo, Team, User int64
	Permission            string
}

func id(n int64) string { return strconv.FormatInt(n, 10) }

// OrgKey is github/<org_id>; it is also the approved_provider_scopes.scope_key
// of an org (the installation id is the scope's external_id).
func OrgKey(org int64) string { return "github/" + id(org) }

// RepoKey is github/<org_id>/repo/<repo_id>.
func RepoKey(org, repo int64) string { return OrgKey(org) + "/repo/" + id(repo) }

// TeamKey is github/<org_id>/team/<team_id>.
func TeamKey(org, team int64) string { return OrgKey(org) + "/team/" + id(team) }

// TempTeamSlug is the deterministic slug (and name) of the broker's temporary
// team for repo at perm. Every grant for the same repo and permission shares
// it; it is deleted only when no grant needs it (GH-015).
func TempTeamSlug(repo int64, perm string) string { return TempTeamSlugPrefix + id(repo) + "-" + perm }

// Key is the canonical edge key:
//
//	collab:           github/<org>/repo/<repo>/collab/<user>
//	member:           github/<org>/team/<team>/member/<user>
//	temp-team-member: github/<org>/repo/<repo>/temp-team/<perm>/member/<user>
func (e Edge) Key() string {
	switch e.Kind {
	case EdgeCollaborator:
		return RepoKey(e.Org, e.Repo) + "/collab/" + id(e.User)
	case EdgeTeamMember:
		return TeamKey(e.Org, e.Team) + "/member/" + id(e.User)
	case EdgeTempTeamMember:
		return RepoKey(e.Org, e.Repo) + "/temp-team/" + e.Permission + "/member/" + id(e.User)
	}
	return ""
}

// ParentKeys are the canonical parents (resources.parent_keys): the org, then
// the repo (collaborator, temp team) or the team (existing team). The user is
// not a parent: a user is an identity, not an org-managed resource, and is
// checked through the beneficiary's active github identity mapping instead
// (provider_principal_id = the user id in the key). The temporary team is not
// a parent either (the broker creates it); the worker checks a present team.
func (e Edge) ParentKeys() []string {
	if e.Kind == EdgeTeamMember {
		return []string{OrgKey(e.Org), TeamKey(e.Org, e.Team)}
	}
	return []string{OrgKey(e.Org), RepoKey(e.Org, e.Repo)}
}

// EntitlementKind is the only entitlement kind requestable on the edge.
func (e Edge) EntitlementKind() string {
	switch e.Kind {
	case EdgeTeamMember:
		return KindTeamMember
	case EdgeTempTeamMember:
		return KindTempTeamMember
	}
	return KindCollaborator
}

// parseID parses a canonical positive decimal id (no sign, no leading zero).
func parseID(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n > 0 && id(n) == s
}

func bad(key string) error { return fmt.Errorf("%w: %q", ErrInvalidKey, key) }

// ParseOrgKey parses github/<org_id>.
func ParseOrgKey(key string) (int64, error) {
	rest, ok := strings.CutPrefix(key, "github/")
	n, okID := parseID(rest)
	if !ok || !okID {
		return 0, bad(key)
	}
	return n, nil
}

func parseChild(key, kind string) (int64, int64, error) {
	p := strings.Split(key, "/")
	if len(p) != 4 || p[0] != "github" || p[2] != kind {
		return 0, 0, bad(key)
	}
	o, ok1 := parseID(p[1])
	c, ok2 := parseID(p[3])
	if !ok1 || !ok2 {
		return 0, 0, bad(key)
	}
	return o, c, nil
}

// ParseRepoKey parses github/<org_id>/repo/<repo_id>.
func ParseRepoKey(key string) (org, repo int64, err error) { return parseChild(key, "repo") }

// ParseTeamKey parses github/<org_id>/team/<team_id>.
func ParseTeamKey(key string) (org, team int64, err error) { return parseChild(key, "team") }

// ParseEdgeKey parses any requestable edge key.
func ParseEdgeKey(key string) (Edge, error) {
	p := strings.Split(key, "/")
	var e Edge
	switch {
	case len(p) == 6 && p[2] == "repo" && p[4] == "collab":
		e.Kind = EdgeCollaborator
	case len(p) == 6 && p[2] == "team" && p[4] == "member":
		e.Kind = EdgeTeamMember
	case len(p) == 8 && p[2] == "repo" && p[4] == "temp-team" && p[6] == "member" && ValidPermission(p[5]):
		e.Kind, e.Permission = EdgeTempTeamMember, p[5]
	default:
		return Edge{}, bad(key)
	}
	o, ok1 := parseID(p[1])
	c, ok2 := parseID(p[3])
	u, ok3 := parseID(p[len(p)-1])
	if p[0] != "github" || !ok1 || !ok2 || !ok3 {
		return Edge{}, bad(key)
	}
	e.Org, e.User = o, u
	if e.Kind == EdgeTeamMember {
		e.Team = c
	} else {
		e.Repo = c
	}
	return e, nil
}

// DeriveParents gives a GitHub edge that has no stored row yet its canonical
// parents (guard.DerivedParents.Derive); other keys are not ok.
func DeriveParents(edgeKey string) ([]string, bool) {
	e, err := ParseEdgeKey(edgeKey)
	if err != nil {
		return nil, false
	}
	return e.ParentKeys(), true
}

func badEnt(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidEntitlement, fmt.Sprintf(format, a...))
}

// CheckEntitlement validates an entitlement against its edge: the kind the
// edge allows, a grantable permission (equal to the key's for a temp team),
// and for an existing team 1..MaxRequestedRepos unique repo keys in the org.
func CheckEntitlement(e Edge, ent domain.Entitlement) error {
	switch {
	case ent.IAM != nil || ent.EKS != nil:
		return badEnt("iam/eks detail on a github entitlement")
	case ent.Kind != e.EntitlementKind():
		return badEnt("kind must be %s for this edge", e.EntitlementKind())
	case e.Kind == EdgeTeamMember:
		if ent.Permission != PermMember || ent.GitHub == nil || len(ent.GitHub.Repos) == 0 ||
			len(ent.GitHub.Repos) > MaxRequestedRepos {
			return badEnt("team membership needs permission %s and 1-%d requested repos", PermMember, MaxRequestedRepos)
		}
		for i, r := range ent.GitHub.Repos {
			o, _, err := ParseRepoKey(r)
			if err != nil || o != e.Org || slices.Contains(ent.GitHub.Repos[:i], r) {
				return badEnt("requested repo %q", r)
			}
		}
		return nil
	case ent.GitHub != nil:
		return badEnt("github detail only for %s", KindTeamMember)
	case !ValidPermission(ent.Permission):
		return badEnt("permission %q", ent.Permission)
	case e.Kind == EdgeTempTeamMember && ent.Permission != e.Permission:
		return badEnt("permission must equal the temp team key's %q", e.Permission)
	}
	return nil
}

// OrgConfig is an approved org's admin configuration
// (approved_provider_scopes.github_config, GH-005/GH-006). RepoPermissions
// (decimal repo id -> allowlist) replaces AllowedPermissions for that repo; an
// empty list disables the repo. Outside collaborators (non-org-members, the
// only invitation path) and temporary teams are off unless enabled.
type OrgConfig struct {
	AllowedPermissions        []string            `json:"allowed_permissions"`
	RepoPermissions           map[string][]string `json:"repo_permissions,omitzero"`
	AllowOutsideCollaborators bool                `json:"allow_outside_collaborators"`
	AllowTempTeams            bool                `json:"allow_temp_teams"`
}

func validPerms(ps []string, least int) bool {
	if len(ps) < least || len(ps) > len(Permissions) {
		return false
	}
	for i, p := range ps {
		if !ValidPermission(p) || slices.Contains(ps[:i], p) {
			return false
		}
	}
	return true
}

// Validate checks a config before it is stored.
func (c OrgConfig) Validate() error {
	if !validPerms(c.AllowedPermissions, 1) {
		return badEnt("allowed_permissions: 1-%d unique of %v", len(Permissions), Permissions)
	}
	for r, ps := range c.RepoPermissions {
		if _, ok := parseID(r); !ok || !validPerms(ps, 0) {
			return badEnt("repo_permissions[%q]", r)
		}
	}
	return nil
}

// Allows reports whether perm may be granted on repo.
func (c OrgConfig) Allows(repo int64, perm string) bool {
	ps, ok := c.RepoPermissions[id(repo)]
	if !ok {
		ps = c.AllowedPermissions
	}
	return slices.Contains(ps, perm)
}

// VerificationOAuth is the identity mapping (identity_mappings, provider 'github', GH-012) method: the
// immutable user id is provider_principal_id (decimal), the login at proof
// time is provider_principal_name, and verification_method is
// VerificationOAuth. Only an authenticated GitHub session creates one.
const VerificationOAuth = "github_oauth"

// resources.provider_ids keys written by Discover.
const (
	IDID     = "id"      // database id (decimal)
	IDNodeID = "node_id" // GraphQL node id
	IDLogin  = "login"   // org login
	IDName   = "name"    // repo full_name (owner/name), team slug
)

// resources.metadata keys written by Discover (providers.Resource.Metadata).
// JSON values are canonical (sorted by id).
const (
	MetaMemberIDs       = "member_ids"          // org: JSON array of active member user ids
	MetaPendingInvitees = "pending_invitee_ids" // repo: JSON array of user ids with an open repo invitation
	MetaTeamSlug        = "slug"                // team
	MetaParentTeamID    = "parent_team_id"      // team: decimal, "" for a root team
	MetaIDPSynced       = "idp_synced"          // team: "true" when IdP/team-sync/EMU managed (never mutated, GH matrix H10b)
	MetaComputedRepos   = "computed_repos"      // team: JSON [{"repo_id":n,"permission":p}] incl. ancestor teams (spec 4.3)
	MetaBrokerCreated   = "broker_created"      // team: "true" only for a broker temporary team with creation evidence
	MetaPermission      = "permission"          // collaborator edge: role_name; team membership edge: role
	MetaTeamMemberState = "state"               // team membership edge: active | pending
)

// TagTopicPrefix marks topics in a repo's Tags. A repo's Tags are its custom properties (name -> value) plus
// one "topic:<topic>" -> "true" per topic, so a scope protect tag
// (approved_provider_scopes.protect_tag_key/value, ADR-0012) matches either a
// custom property or a topic. Orgs, teams and users carry no tags: admin
// selection only.
const TagTopicPrefix = "topic:"

// Drift kinds (drift_events.kind) the worker reports; nothing is ever
// restored or removed because of one (GH-022, GH-023, GH-024).
const (
	DriftPermissionChanged   = "GITHUB_PERMISSION_CHANGED"   // owned edge's live permission/role differs
	DriftAccessLost          = "GITHUB_ACCESS_LOST"          // owned edge removed externally
	DriftTeamScopeChanged    = "GITHUB_TEAM_SCOPE_CHANGED"   // a team with an active grant reaches different repos
	DriftTempTeamExternal    = "GITHUB_TEMP_TEAM_EXTERNAL"   // temp team gained a member, repo or child team we did not add
	DriftTempTeamRetained    = "GITHUB_TEMP_TEAM_RETAINED"   // temp team kept: dependencies not clear
	DriftInstallationChanged = "GITHUB_INSTALLATION_CHANGED" // discovered installation id differs from the approved one
	DriftInvitationExternal  = "GITHUB_INVITATION_EXTERNAL"  // open invitation for the user we did not issue
)
