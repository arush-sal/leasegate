package github

import "context"

// API is the narrow GitHub surface the adapter uses, keyed by immutable
// numeric ids (the implementation resolves logins and names per call).
// Client implements it over go-github; tests run Client against ghfake.
//
// By construction there is no organization membership or organization
// invitation write (no PUT/DELETE /orgs/{org}/memberships, no POST
// /orgs/{org}/invitations, GH-017/F-4: LeaseGate never invites anyone to an
// org nor removes anyone from one), no team update, no repository write
// beyond collaborators and invitations, and no team-repository write except
// SetTeamRepo, which the adapter calls only on a broker temporary team
// (TestAPIHasNoOrgMembershipWrite).
type API interface {
	// Installations lists the App's organization installations (App JWT).
	Installations(ctx context.Context) ([]Installation, error)

	Org(ctx context.Context, org int64) (Org, error)
	Repos(ctx context.Context, org int64) ([]Repo, error)
	// Repo reads one repository of org (an error if it belongs elsewhere)
	// with its topics and custom properties.
	Repo(ctx context.Context, org, repo int64) (Repo, error)
	OrgMembers(ctx context.Context, org int64) ([]int64, error)
	// OrgMembership is nil when the user is neither a member nor invited.
	OrgMembership(ctx context.Context, org, user int64) (*Membership, error)
	// Collaborators lists the direct collaborators (affiliation=direct).
	Collaborators(ctx context.Context, org, repo int64) ([]Collaborator, error)
	Invitations(ctx context.Context, org, repo int64) ([]Invitation, error)
	Teams(ctx context.Context, org int64) ([]Team, error)
	// Team and TeamBySlug are nil when no such team exists.
	Team(ctx context.Context, org, team int64) (*Team, error)
	TeamBySlug(ctx context.Context, org int64, slug string) (*Team, error)
	TeamRepos(ctx context.Context, org, team int64) ([]TeamRepo, error)
	TeamMembers(ctx context.Context, org, team int64) ([]int64, error)
	// TeamMembership is nil when the user has no membership in the team.
	TeamMembership(ctx context.Context, org, team, user int64) (*Membership, error)
	ChildTeams(ctx context.Context, org, team int64) ([]int64, error)
	// TeamIDPSynced reports team-sync group mappings or external (EMU)
	// groups on the team; anything it cannot rule out counts as synced.
	TeamIDPSynced(ctx context.Context, org, team int64) (bool, error)

	// AddCollaborator returns the invitation id of a 201 response, or 0 for
	// a 204 direct add. The REST call is an upsert: the adapter calls it only
	// with no direct edge and no open invitation for the user.
	AddCollaborator(ctx context.Context, org, repo, user int64, perm string) (int64, error)
	RemoveCollaborator(ctx context.Context, org, repo, user int64) error
	DeleteInvitation(ctx context.Context, org, repo, invitation int64) error
	// AddTeamMember adds role member. On a non-member it would send an org
	// invitation: the adapter calls it only after a live active membership.
	AddTeamMember(ctx context.Context, org, team, user int64) error
	RemoveTeamMember(ctx context.Context, org, team, user int64) error
	// CreateTeam creates a secret root team named slug.
	CreateTeam(ctx context.Context, org int64, slug, description string) (Team, error)
	SetTeamRepo(ctx context.Context, org, team, repo int64, perm string) error
	DeleteTeam(ctx context.Context, org, team int64) error
}

// Installation is one org installation of the App.
type Installation struct {
	ID, OrgID int64
	OrgLogin  string
}

// Org is an organization.
type Org struct {
	ID            int64
	NodeID, Login string
}

// Repo is a repository; Properties are its custom property values (multi-select joined by ",").
type Repo struct {
	ID                  int64
	NodeID, Owner, Name string
	Topics              []string
	Properties          map[string]string
}

// Collaborator is a direct repository collaborator; Role is role_name.
type Collaborator struct {
	UserID int64
	Login  string
	Role   string
}

// Invitation is an open repository invitation.
type Invitation struct {
	ID, UserID int64
	Permission string
}

// Team is an org team. Description carries the broker creation evidence of
// a temporary team (BrokerMarker).
type Team struct {
	ID, ParentID                       int64
	NodeID, Slug, Description, Privacy string
}

// TeamRepo is one repository a team grants, at Permission.
type TeamRepo struct {
	RepoID     int64
	Permission string
}

// Membership is an org or team membership.
type Membership struct{ Role, State string }
