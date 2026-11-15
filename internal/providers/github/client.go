package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	gh "github.com/google/go-github/v93/github"

	"github.com/arush-sal/leasegate/internal/providers"
)

// DefaultEndpoint is the GitHub REST API.
const DefaultEndpoint = "https://api.github.com"

// InstallationFunc returns the approved installation id of an org (the
// approved github scope's external_id); an error refuses the call.
type InstallationFunc func(ctx context.Context, org int64) (int64, error)

// Client is API over go-github, authenticated as a GitHub App: an RS256
// App JWT (stdlib crypto) for /app endpoints and, per org, an installation
// token for the org's approved installation only. Tokens live in memory and
// are never logged or returned.
type Client struct {
	appID        int64
	key          *rsa.PrivateKey
	base         string
	hc           *http.Client
	installation InstallationFunc
	now          func() time.Time

	mu     sync.Mutex
	tokens map[int64]token
}

type token struct {
	value   string
	expires time.Time
}

var _ API = (*Client)(nil)

// ParsePrivateKey parses the App's PEM key (PKCS#1 or PKCS#8 RSA).
func ParsePrivateKey(pemKey string) (*rsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(pemKey))
	if b == nil {
		return nil, errors.New("github: private key is not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, errors.New("github: private key is not an RSA PKCS#1/PKCS#8 key")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("github: private key is not RSA")
	}
	return rk, nil
}

// NewClient returns the App client. endpoint "" is DefaultEndpoint.
func NewClient(appID int64, key *rsa.PrivateKey, endpoint string, installation InstallationFunc) *Client {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	return &Client{appID: appID, key: key, base: strings.TrimRight(endpoint, "/") + "/", hc: &http.Client{Timeout: 30 * time.Second},
		installation: installation, now: time.Now, tokens: map[int64]token{}}
}

// AppJWT is the App's RS256 JWT (iat 60s back for clock skew, 9 min life).
func (c *Client) AppJWT() (string, error) {
	now := c.now()
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"}) // plain data: cannot fail
	claims, _ := json.Marshal(map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(9 * time.Minute).Unix(),
		"iss": strconv.FormatInt(c.appID, 10)})
	signing := enc.EncodeToString(hdr) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("github: sign app jwt: %w", err)
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

func (c *Client) client(tok string) *gh.Client {
	base := c.base
	g, _ := gh.NewClient(gh.WithHTTPClient(&http.Client{Timeout: c.hc.Timeout, Transport: c.hc.Transport}), gh.WithAuthToken(tok),
		gh.WithURLs(&base, &base), gh.WithUserAgent("leasegate")) // options are static and valid: cannot fail
	return g
}

func (c *Client) app() (*gh.Client, error) {
	j, err := c.AppJWT()
	if err != nil {
		return nil, err
	}
	return c.client(j), nil
}

// org returns a client on org's approved installation token.
func (c *Client) org(ctx context.Context, org int64) (*gh.Client, error) {
	inst, err := c.installation(ctx, org)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	t, ok := c.tokens[inst]
	c.mu.Unlock()
	if !ok || c.now().After(t.expires.Add(-2*time.Minute)) {
		a, err := c.app()
		if err != nil {
			return nil, err
		}
		it, _, err := a.Apps.CreateInstallationToken(ctx, inst, nil)
		if err != nil {
			return nil, classify("CreateInstallationToken", err)
		}
		t = token{value: it.GetToken(), expires: it.GetExpiresAt().Time}
		c.mu.Lock()
		c.tokens[inst] = t
		c.mu.Unlock()
	}
	return c.client(t.value), nil
}

// classify: rate limits, 5xx and transport errors are transient; any other
// API error (401, 403 org policy, 404, 422) is permanent (spec 8.3).
func classify(op string, err error) error {
	var rl *gh.RateLimitError
	var ab *gh.AbuseRateLimitError
	var er *gh.ErrorResponse
	switch {
	case err == nil:
		return nil
	case errors.As(err, &rl), errors.As(err, &ab):
		return fmt.Errorf("github: %s: %w", op, err)
	case errors.As(err, &er) && er.Response != nil && er.Response.StatusCode < 500 && er.Response.StatusCode != http.StatusTooManyRequests:
		return fmt.Errorf("github: %s: %w: %w", op, providers.ErrPermanent, err)
	}
	return fmt.Errorf("github: %s: %w", op, err)
}

func status(err error) int {
	var er *gh.ErrorResponse
	if errors.As(err, &er) && er.Response != nil {
		return er.Response.StatusCode
	}
	return 0
}

func notFound(err error) bool { return status(err) == http.StatusNotFound }

const perPage = 100

// all pages of a list call.
func all[T any](ctx context.Context, op string, f func(gh.ListOptions) ([]T, *gh.Response, error)) ([]T, error) {
	var out []T
	opt := gh.ListOptions{PerPage: perPage}
	for {
		page, resp, err := f(opt)
		if err != nil {
			return nil, classify(op, err)
		}
		out = append(out, page...)
		if resp == nil || resp.NextPage == 0 {
			return out, ctx.Err()
		}
		opt.Page = resp.NextPage
	}
}

// Installations implements API.
func (c *Client) Installations(ctx context.Context) ([]Installation, error) {
	a, err := c.app()
	if err != nil {
		return nil, err
	}
	is, err := all(ctx, "ListInstallations", func(o gh.ListOptions) ([]*gh.Installation, *gh.Response, error) {
		return a.Apps.ListInstallations(ctx, &o)
	})
	if err != nil {
		return nil, err
	}
	var out []Installation
	for _, i := range is {
		if i.GetTargetType() == "Organization" && i.GetAccount().GetID() > 0 {
			out = append(out, Installation{ID: i.GetID(), OrgID: i.GetAccount().GetID(), OrgLogin: i.GetAccount().GetLogin()})
		}
	}
	return out, nil
}

// Org implements API.
func (c *Client) Org(ctx context.Context, org int64) (Org, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return Org{}, err
	}
	o, _, err := g.Organizations.GetByID(ctx, org)
	if err != nil {
		return Org{}, classify("GetOrg", err)
	}
	return Org{ID: o.GetID(), NodeID: o.GetNodeID(), Login: o.GetLogin()}, nil
}

func (c *Client) orgLogin(ctx context.Context, g *gh.Client, org int64) (string, error) {
	o, _, err := g.Organizations.GetByID(ctx, org)
	if err != nil {
		return "", classify("GetOrg", err)
	}
	return o.GetLogin(), nil
}

// repo resolves a repository of org to owner and name.
func (c *Client) repo(ctx context.Context, g *gh.Client, org, repo int64) (*gh.Repository, error) {
	r, _, err := g.Repositories.GetByID(ctx, repo)
	if err != nil {
		return nil, classify("GetRepo", err)
	}
	if r.GetOwner().GetID() != org {
		return nil, fmt.Errorf("github: %w: repository %d is not in org %d", providers.ErrPermanent, repo, org)
	}
	return r, nil
}

func (c *Client) login(ctx context.Context, g *gh.Client, user int64) (string, error) {
	u, _, err := g.Users.GetByID(ctx, user)
	if err != nil {
		return "", classify("GetUser", err)
	}
	return u.GetLogin(), nil
}

func propValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var s []string
		for _, e := range x {
			s = append(s, fmt.Sprint(e))
		}
		return strings.Join(s, ",")
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func toRepo(r *gh.Repository) Repo {
	return Repo{ID: r.GetID(), NodeID: r.GetNodeID(), Owner: r.GetOwner().GetLogin(), Name: r.GetName(),
		Topics: slices.Clone(r.Topics), Properties: map[string]string{}}
}

// Repos implements API: every repository of the installation's org with
// topics and custom properties.
func (c *Client) Repos(ctx context.Context, org int64) ([]Repo, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	login, err := c.orgLogin(ctx, g, org)
	if err != nil {
		return nil, err
	}
	rs, err := all(ctx, "ListRepos", func(o gh.ListOptions) ([]*gh.Repository, *gh.Response, error) {
		return g.Repositories.ListByOrg(ctx, login, &gh.RepositoryListByOrgOptions{ListOptions: o})
	})
	if err != nil {
		return nil, err
	}
	props, err := all(ctx, "ListCustomPropertyValues", func(o gh.ListOptions) ([]*gh.RepoCustomPropertyValue, *gh.Response, error) {
		return g.Organizations.ListCustomPropertyValues(ctx, login, &gh.ListCustomPropertyValuesOptions{ListOptions: o})
	})
	if err != nil {
		return nil, err
	}
	byID := map[int64][]*gh.CustomPropertyValue{}
	for _, p := range props {
		byID[p.RepositoryID] = p.Properties
	}
	var out []Repo
	for _, r := range rs {
		if r.GetOwner().GetID() != org {
			continue
		}
		x := toRepo(r)
		for _, p := range byID[r.GetID()] {
			x.Properties[p.PropertyName] = propValue(p.Value)
		}
		out = append(out, x)
	}
	return out, nil
}

// Repo implements API.
func (c *Client) Repo(ctx context.Context, org, repo int64) (Repo, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return Repo{}, err
	}
	r, err := c.repo(ctx, g, org, repo)
	if err != nil {
		return Repo{}, err
	}
	x := toRepo(r)
	ps, _, err := g.Repositories.GetAllCustomPropertyValues(ctx, x.Owner, x.Name)
	if err != nil {
		return Repo{}, classify("GetCustomPropertyValues", err)
	}
	for _, p := range ps {
		x.Properties[p.PropertyName] = propValue(p.Value)
	}
	return x, nil
}

// OrgMembers implements API.
func (c *Client) OrgMembers(ctx context.Context, org int64) ([]int64, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	login, err := c.orgLogin(ctx, g, org)
	if err != nil {
		return nil, err
	}
	us, err := all(ctx, "ListMembers", func(o gh.ListOptions) ([]*gh.User, *gh.Response, error) {
		return g.Organizations.ListMembers(ctx, login, &gh.ListMembersOptions{ListOptions: o})
	})
	return userIDs(us), err
}

func userIDs(us []*gh.User) []int64 {
	out := []int64{}
	for _, u := range us {
		out = append(out, u.GetID())
	}
	slices.Sort(out)
	return out
}

func membership(m *gh.Membership, err error, op string) (*Membership, error) {
	switch {
	case notFound(err):
		return nil, nil
	case err != nil:
		return nil, classify(op, err)
	}
	return &Membership{Role: m.GetRole(), State: m.GetState()}, nil
}

// OrgMembership implements API.
func (c *Client) OrgMembership(ctx context.Context, org, user int64) (*Membership, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	login, err := c.orgLogin(ctx, g, org)
	if err != nil {
		return nil, err
	}
	u, err := c.login(ctx, g, user)
	if err != nil {
		return nil, err
	}
	m, _, err := g.Organizations.GetOrgMembership(ctx, u, login)
	return membership(m, err, "GetOrgMembership")
}

// Collaborators implements API.
func (c *Client) Collaborators(ctx context.Context, org, repo int64) ([]Collaborator, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	r, err := c.repo(ctx, g, org, repo)
	if err != nil {
		return nil, err
	}
	us, err := all(ctx, "ListCollaborators", func(o gh.ListOptions) ([]*gh.User, *gh.Response, error) {
		return g.Repositories.ListCollaborators(ctx, r.GetOwner().GetLogin(), r.GetName(),
			&gh.ListCollaboratorsOptions{Affiliation: "direct", ListOptions: o})
	})
	var out []Collaborator
	for _, u := range us {
		out = append(out, Collaborator{UserID: u.GetID(), Login: u.GetLogin(), Role: u.GetRoleName()})
	}
	return out, err
}

// Invitations implements API.
func (c *Client) Invitations(ctx context.Context, org, repo int64) ([]Invitation, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	r, err := c.repo(ctx, g, org, repo)
	if err != nil {
		return nil, err
	}
	is, err := all(ctx, "ListInvitations", func(o gh.ListOptions) ([]*gh.RepositoryInvitation, *gh.Response, error) {
		return g.Repositories.ListInvitations(ctx, r.GetOwner().GetLogin(), r.GetName(), &o)
	})
	var out []Invitation
	for _, i := range is {
		out = append(out, Invitation{ID: i.GetID(), UserID: i.GetInvitee().GetID(), Permission: i.GetPermissions()})
	}
	return out, err
}

func toTeam(t *gh.Team) Team {
	return Team{ID: t.GetID(), ParentID: t.GetParent().GetID(), NodeID: t.GetNodeID(), Slug: t.GetSlug(),
		Description: t.GetDescription(), Privacy: t.GetPrivacy()}
}

// Teams implements API.
func (c *Client) Teams(ctx context.Context, org int64) ([]Team, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	login, err := c.orgLogin(ctx, g, org)
	if err != nil {
		return nil, err
	}
	ts, err := all(ctx, "ListTeams", func(o gh.ListOptions) ([]*gh.Team, *gh.Response, error) {
		return g.Teams.ListTeams(ctx, login, &o)
	})
	var out []Team
	for _, t := range ts {
		out = append(out, toTeam(t))
	}
	return out, err
}

func team(t *gh.Team, err error, op string) (*Team, error) {
	switch {
	case notFound(err):
		return nil, nil
	case err != nil:
		return nil, classify(op, err)
	}
	x := toTeam(t)
	return &x, nil
}

// Team implements API.
func (c *Client) Team(ctx context.Context, org, id int64) (*Team, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	t, _, err := g.Teams.GetTeamByID(ctx, org, id)
	return team(t, err, "GetTeam")
}

// TeamBySlug implements API.
func (c *Client) TeamBySlug(ctx context.Context, org int64, slug string) (*Team, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	login, err := c.orgLogin(ctx, g, org)
	if err != nil {
		return nil, err
	}
	t, _, err := g.Teams.GetTeamBySlug(ctx, login, slug)
	return team(t, err, "GetTeamBySlug")
}

// RepoPermission is the role of a permissions object or role_name.
func RepoPermission(role string, p *gh.RepositoryPermissions) string {
	switch {
	case role != "":
		return role
	case p == nil:
		return ""
	case p.GetAdmin():
		return "admin"
	case p.GetMaintain():
		return "maintain"
	case p.GetPush():
		return "write"
	case p.GetTriage():
		return "triage"
	case p.GetPull():
		return "read"
	}
	return ""
}

// TeamRepos implements API.
func (c *Client) TeamRepos(ctx context.Context, org, id int64) ([]TeamRepo, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	rs, err := all(ctx, "ListTeamRepos", func(o gh.ListOptions) ([]*gh.Repository, *gh.Response, error) {
		return g.Teams.ListTeamReposByID(ctx, org, id, &o)
	})
	var out []TeamRepo
	for _, r := range rs {
		out = append(out, TeamRepo{RepoID: r.GetID(), Permission: RepoPermission(r.GetRoleName(), r.Permissions)})
	}
	return out, err
}

// TeamMembers implements API.
func (c *Client) TeamMembers(ctx context.Context, org, id int64) ([]int64, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	us, err := all(ctx, "ListTeamMembers", func(o gh.ListOptions) ([]*gh.User, *gh.Response, error) {
		return g.Teams.ListTeamMembersByID(ctx, org, id, &gh.TeamListTeamMembersOptions{ListOptions: o})
	})
	return userIDs(us), err
}

// TeamMembership implements API.
func (c *Client) TeamMembership(ctx context.Context, org, id, user int64) (*Membership, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	u, err := c.login(ctx, g, user)
	if err != nil {
		return nil, err
	}
	m, _, err := g.Teams.GetTeamMembershipByID(ctx, org, id, u)
	return membership(m, err, "GetTeamMembership")
}

// ChildTeams implements API.
func (c *Client) ChildTeams(ctx context.Context, org, id int64) ([]int64, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return nil, err
	}
	ts, err := all(ctx, "ListChildTeams", func(o gh.ListOptions) ([]*gh.Team, *gh.Response, error) {
		return g.Teams.ListChildTeamsByParentID(ctx, org, id, &o)
	})
	out := []int64{}
	for _, t := range ts {
		out = append(out, t.GetID())
	}
	return out, err
}

// TeamIDPSynced implements API. A 404 means the feature is not in use; any
// other failure fails closed as synced (PENDING-SANDBOX: plan-dependent
// responses are UNVERIFIED).
func (c *Client) TeamIDPSynced(ctx context.Context, org, id int64) (bool, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return true, err
	}
	l, _, err := g.Teams.ListIDPGroupsForTeamByID(ctx, org, id)
	switch {
	case err == nil && len(l.Groups) > 0:
		return true, nil
	case err != nil && !notFound(err):
		if errors.Is(classify("", err), providers.ErrPermanent) {
			return true, nil
		}
		return true, classify("ListIDPGroupsForTeam", err)
	}
	t, _, err := g.Teams.GetTeamByID(ctx, org, id)
	if err != nil {
		return true, classify("GetTeam", err)
	}
	login, err := c.orgLogin(ctx, g, org)
	if err != nil {
		return true, err
	}
	x, _, err := g.Teams.ListExternalGroupsForTeamBySlug(ctx, login, t.GetSlug())
	switch {
	case notFound(err):
		return false, nil
	case err != nil:
		if errors.Is(classify("", err), providers.ErrPermanent) {
			return true, nil
		}
		return true, classify("ListExternalGroupsForTeam", err)
	}
	return len(x.Groups) > 0, nil
}

// apiPermission maps a grantable permission to the REST permission value.
func apiPermission(p string) string {
	switch p {
	case "read":
		return "pull"
	case "write":
		return "push"
	}
	return p
}

// AddCollaborator implements API.
func (c *Client) AddCollaborator(ctx context.Context, org, repo, user int64, perm string) (int64, error) {
	if !ValidPermission(perm) {
		return 0, fmt.Errorf("github: %w: permission %q", providers.ErrPermanent, perm)
	}
	g, err := c.org(ctx, org)
	if err != nil {
		return 0, err
	}
	r, err := c.repo(ctx, g, org, repo)
	if err != nil {
		return 0, err
	}
	u, err := c.login(ctx, g, user)
	if err != nil {
		return 0, err
	}
	inv, resp, err := g.Repositories.AddCollaborator(ctx, r.GetOwner().GetLogin(), r.GetName(), u,
		gh.AddCollaboratorRequest{Permission: new(apiPermission(perm))})
	if err != nil {
		return 0, classify("AddCollaborator", err)
	}
	if resp != nil && resp.StatusCode == http.StatusCreated {
		if inv.GetID() == 0 {
			return 0, errors.New("github: AddCollaborator: 201 without an invitation id")
		}
		return inv.GetID(), nil
	}
	return 0, nil
}

// RemoveCollaborator implements API.
func (c *Client) RemoveCollaborator(ctx context.Context, org, repo, user int64) error {
	g, err := c.org(ctx, org)
	if err != nil {
		return err
	}
	r, err := c.repo(ctx, g, org, repo)
	if err != nil {
		return err
	}
	u, err := c.login(ctx, g, user)
	if err != nil {
		return err
	}
	_, err = g.Repositories.RemoveCollaborator(ctx, r.GetOwner().GetLogin(), r.GetName(), u)
	return classify("RemoveCollaborator", err)
}

// DeleteInvitation implements API; already gone is success.
func (c *Client) DeleteInvitation(ctx context.Context, org, repo, invitation int64) error {
	g, err := c.org(ctx, org)
	if err != nil {
		return err
	}
	r, err := c.repo(ctx, g, org, repo)
	if err != nil {
		return err
	}
	_, err = g.Repositories.DeleteInvitation(ctx, r.GetOwner().GetLogin(), r.GetName(), invitation)
	if notFound(err) {
		return nil
	}
	return classify("DeleteInvitation", err)
}

// AddTeamMember implements API.
func (c *Client) AddTeamMember(ctx context.Context, org, id, user int64) error {
	g, err := c.org(ctx, org)
	if err != nil {
		return err
	}
	u, err := c.login(ctx, g, user)
	if err != nil {
		return err
	}
	m, _, err := g.Teams.AddTeamMembershipByID(ctx, org, id, u, gh.AddTeamMembershipRequest{Role: new("member")})
	if err != nil {
		return classify("AddTeamMembership", err)
	}
	// The adapter checked an active org membership just before; a membership
	// lost in between makes GitHub invite the user to the org (Codex P4 H6).
	// The returned state shows it: take the team membership back at once and
	// refuse permanently, so an administrator is alerted and cancels the org
	// invitation. The read-then-PUT window itself cannot be closed through
	// the REST API.
	if m.GetState() != "active" {
		_, rerr := g.Teams.RemoveTeamMembershipByID(ctx, org, id, u)
		return errors.Join(fmt.Errorf("github: team %d membership for user %d is %q (an org invitation may be pending): %w",
			id, user, m.GetState(), ErrOrgMembership), classify("RemoveTeamMembership", rerr))
	}
	return nil
}

// RemoveTeamMember implements API.
func (c *Client) RemoveTeamMember(ctx context.Context, org, id, user int64) error {
	g, err := c.org(ctx, org)
	if err != nil {
		return err
	}
	u, err := c.login(ctx, g, user)
	if err != nil {
		return err
	}
	_, err = g.Teams.RemoveTeamMembershipByID(ctx, org, id, u)
	return classify("RemoveTeamMembership", err)
}

// CreateTeam implements API.
func (c *Client) CreateTeam(ctx context.Context, org int64, slug, description string) (Team, error) {
	g, err := c.org(ctx, org)
	if err != nil {
		return Team{}, err
	}
	login, err := c.orgLogin(ctx, g, org)
	if err != nil {
		return Team{}, err
	}
	secret := "secret"
	t, _, err := g.Teams.CreateTeam(ctx, login, gh.CreateTeamRequest{Name: slug, Description: &description, Privacy: &secret})
	if err != nil {
		return Team{}, classify("CreateTeam", err)
	}
	return toTeam(t), nil
}

// SetTeamRepo implements API.
func (c *Client) SetTeamRepo(ctx context.Context, org, id, repo int64, perm string) error {
	if !ValidPermission(perm) {
		return fmt.Errorf("github: %w: permission %q", providers.ErrPermanent, perm)
	}
	g, err := c.org(ctx, org)
	if err != nil {
		return err
	}
	r, err := c.repo(ctx, g, org, repo)
	if err != nil {
		return err
	}
	_, err = g.Teams.AddTeamRepoByID(ctx, org, id, r.GetOwner().GetLogin(), r.GetName(),
		gh.AddTeamRepoRequest{Permission: new(apiPermission(perm))})
	return classify("AddTeamRepo", err)
}

// DeleteTeam implements API; already gone is success.
func (c *Client) DeleteTeam(ctx context.Context, org, id int64) error {
	g, err := c.org(ctx, org)
	if err != nil {
		return err
	}
	_, err = g.Teams.DeleteTeamByID(ctx, org, id)
	if notFound(err) {
		return nil
	}
	return classify("DeleteTeam", err)
}
