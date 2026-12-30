package github

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/providers"
)

// Observed attribute names (providers.ObservedState.Attributes), outside the
// hash unless noted.
const (
	AttrOrgMembership      = "org_membership"       // live org membership state: active | pending | none
	AttrRepoTags           = "repo_tags"            // live repo tags (JSON, TagTopicPrefix rule), fresh protect-tag check
	AttrIDPSynced          = "idp_synced"           // existing team: "true" when IdP synced (never mutated)
	AttrTeamRepos          = "team_repos"           // existing team: computed repos incl. ancestors (JSON, MetaComputedRepos shape)
	AttrTeamRepoTags       = "team_repo_tags"       // existing team: live tags of every computed repo (JSON {"<repo id>": tags})
	AttrTeamID             = "team_id"              // temp team id ("" when absent; in the hash)
	AttrTeamOperation      = "team_operation"       // temp team creation evidence: the operation id in its description
	AttrTeamRepoPermission = "team_repo_permission" // temp team's permission on the key repo ("" none)
	AttrTeamExtra          = "team_extra"           // temp team has other repos or child teams: "true"
	AttrTeamMembers        = "team_members"         // temp team member count
	AttrBrokerTeam         = "broker_team"          // existing team: "true" when it is a broker temp team (never requested as one)
)

// TempTeamSlugPrefix starts every broker temp team slug (TempTeamSlug).
const TempTeamSlugPrefix = "leasegate-tmp-"

// BrokerMarker prefixes the operation id in a broker temporary team's
// description (creation evidence, GH-008).
const BrokerMarker = "leasegate:operation-id="

// ErrOrgMembership is the permanent refusal of a team write for a user who is
// not an active org member: the write would send an org invitation (F-4).
var ErrOrgMembership = fmt.Errorf("%w: user is not an active org member: an administrator must add them to the org",
	providers.ErrPermanent)

func perm(format string, a ...any) error {
	return fmt.Errorf("github: %w: %s", providers.ErrPermanent, fmt.Sprintf(format, a...))
}

// Provider is the GitHub App adapter (spec 9.4): observations only. It
// never writes over a present collaborator, open invitation or membership
// (the REST writes upsert), never mutates an IdP-synced team, never adds a
// team member who is not an active org member, never changes an existing
// team's repositories, and removes only an edge whose live role is the
// recorded one. Temporary teams are created with creation evidence and
// deleted only by CleanupTempTeam. No internal retries.
type Provider struct{ api API }

var _ providers.Provider = (*Provider)(nil)

// New returns the adapter over api.
func New(api API) *Provider { return &Provider{api: api} }

func (p *Provider) edge(t providers.Target, needPrincipal bool) (Edge, error) {
	e, err := ParseEdgeKey(t.EdgeKey)
	switch {
	case err != nil:
		return e, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	case needPrincipal && t.PrincipalID != id(e.User):
		return e, perm("principal %q is not the key's user %d (ID-003)", t.PrincipalID, e.User)
	}
	return e, nil
}

// state is one live readback of a target.
type state struct {
	edge       Edge
	orgMember  string
	repoTags   map[string]string
	role       string // collaborator role or team membership role ("" absent)
	mstate     string // team membership state
	present    bool
	invites    []Invitation // open invitations for the user on the repo
	team       *Team        // existing team or temp team (nil: temp team absent)
	synced     bool
	teamRepos  []TeamRepo                   // existing team: computed; temp team: direct
	reachTags  map[string]map[string]string // existing team: RepoTags per computed repo id
	children   int
	members    int
	teamPerm   string
	teamOp     string
	brokerTeam bool
}

// BrokerOperation is the operation id in a broker temp team description ("" none).
func BrokerOperation(t *Team) string {
	if t == nil || !strings.HasPrefix(t.Slug, TempTeamSlugPrefix) {
		return ""
	}
	_, after, ok := strings.Cut(t.Description, BrokerMarker)
	if !ok {
		return ""
	}
	if u, err := uuid.Parse(strings.Fields(after + " ")[0]); err == nil {
		return u.String()
	}
	return ""
}

// RepoTags are a repo's tags: custom properties plus "topic:<t>" = "true".
func RepoTags(r Repo) map[string]string {
	tags := maps.Clone(r.Properties)
	if tags == nil {
		tags = map[string]string{}
	}
	for _, t := range r.Topics {
		tags[TagTopicPrefix+t] = "true"
	}
	return tags
}

func rank(p string) int {
	return slices.Index([]string{"read", "triage", "write", "maintain", "admin"}, p)
}

// computedRepos is the team's repos including every ancestor's, at the
// highest permission per repo, sorted by repo id.
func (p *Provider) computedRepos(ctx context.Context, org int64, t *Team) ([]TeamRepo, error) {
	best := map[int64]string{}
	seen := map[int64]bool{}
	for cur := t; cur != nil && !seen[cur.ID]; {
		seen[cur.ID] = true
		rs, err := p.api.TeamRepos(ctx, org, cur.ID)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			if rank(r.Permission) > rank(best[r.RepoID]) {
				best[r.RepoID] = r.Permission
			}
		}
		if cur.ParentID == 0 {
			break
		}
		if cur, err = p.api.Team(ctx, org, cur.ParentID); err != nil {
			return nil, err
		}
	}
	out := []TeamRepo{}
	for _, id := range slices.Sorted(maps.Keys(best)) {
		out = append(out, TeamRepo{RepoID: id, Permission: best[id]})
	}
	return out, nil
}

func (p *Provider) orgMembership(ctx context.Context, org, user int64) (string, error) {
	m, err := p.api.OrgMembership(ctx, org, user)
	if err != nil || m == nil {
		return "none", err
	}
	return m.State, nil
}

func (p *Provider) read(ctx context.Context, t providers.Target) (state, error) {
	e, err := p.edge(t, false)
	if err != nil {
		return state{}, err
	}
	st := state{edge: e}
	if st.orgMember, err = p.orgMembership(ctx, e.Org, e.User); err != nil {
		return st, err
	}
	switch e.Kind {
	case EdgeCollaborator:
		return st, p.readCollab(ctx, &st)
	case EdgeTeamMember:
		return st, p.readTeam(ctx, &st)
	}
	return st, p.readTemp(ctx, &st)
}

func (p *Provider) readRepo(ctx context.Context, st *state) error {
	r, err := p.api.Repo(ctx, st.edge.Org, st.edge.Repo)
	if err != nil {
		return err
	}
	st.repoTags = RepoTags(r)
	return nil
}

func (p *Provider) readCollab(ctx context.Context, st *state) error {
	e := st.edge
	if err := p.readRepo(ctx, st); err != nil {
		return err
	}
	cs, err := p.api.Collaborators(ctx, e.Org, e.Repo)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if c.UserID == e.User {
			st.present, st.role = true, c.Role
		}
	}
	is, err := p.api.Invitations(ctx, e.Org, e.Repo)
	if err != nil {
		return err
	}
	for _, i := range is {
		if i.UserID == e.User {
			st.invites = append(st.invites, i)
		}
	}
	return nil
}

func (p *Provider) membership(ctx context.Context, st *state) error {
	m, err := p.api.TeamMembership(ctx, st.edge.Org, st.team.ID, st.edge.User)
	if err != nil || m == nil {
		return err
	}
	st.present, st.role, st.mstate = true, m.Role, m.State
	return nil
}

func (p *Provider) readTeam(ctx context.Context, st *state) error {
	e := st.edge
	t, err := p.api.Team(ctx, e.Org, e.Team)
	switch {
	case err != nil:
		return err
	case t == nil:
		return perm("team %d does not exist in org %d", e.Team, e.Org)
	}
	st.team = t
	if st.synced, err = p.api.TeamIDPSynced(ctx, e.Org, t.ID); err != nil {
		return err
	}
	if st.teamRepos, err = p.computedRepos(ctx, e.Org, t); err != nil {
		return err
	}
	st.reachTags = map[string]map[string]string{}
	for _, r := range st.teamRepos {
		repo, err := p.api.Repo(ctx, e.Org, r.RepoID)
		if err != nil {
			return err
		}
		st.reachTags[id(r.RepoID)] = RepoTags(repo)
	}
	return p.membership(ctx, st)
}

func (p *Provider) readTemp(ctx context.Context, st *state) error {
	e := st.edge
	if err := p.readRepo(ctx, st); err != nil {
		return err
	}
	t, err := p.api.TeamBySlug(ctx, e.Org, TempTeamSlug(e.Repo, e.Permission))
	if err != nil || t == nil {
		return err
	}
	st.team, st.teamOp = t, BrokerOperation(t)
	st.brokerTeam = st.teamOp != "" && t.ParentID == 0
	if st.synced, err = p.api.TeamIDPSynced(ctx, e.Org, t.ID); err != nil { // Codex P4 H3
		return err
	}
	if st.teamRepos, err = p.api.TeamRepos(ctx, e.Org, t.ID); err != nil {
		return err
	}
	for _, r := range st.teamRepos {
		if r.RepoID == e.Repo {
			st.teamPerm = r.Permission
		}
	}
	ch, err := p.api.ChildTeams(ctx, e.Org, t.ID)
	if err != nil {
		return err
	}
	st.children = len(ch)
	ms, err := p.api.TeamMembers(ctx, e.Org, t.ID)
	if err != nil {
		return err
	}
	st.members = len(ms)
	return p.membership(ctx, st)
}

// extra: the temp team reaches more than its one repo, or has child teams.
func (st state) extra() bool {
	return st.children > 0 || len(st.teamRepos) > 1 || (len(st.teamRepos) == 1 && st.teamRepos[0].RepoID != st.edge.Repo)
}

func hashJSON(v any) string {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		panic(fmt.Sprintf("github: hash: %v", err)) // plain data: cannot fail
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

func jsonString(v any) string {
	b, _ := json.Marshal(v, json.Deterministic(true)) // plain data: cannot fail
	return string(b)
}

// TeamScopeDigest binds an existing team's complete computed scope (the
// canonical TeamReposJSON of discovery or a live readback): the approval
// records it and every mutation requires the live scope to match (Codex P4 H1).
func TeamScopeDigest(teamReposJSON string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(teamReposJSON)))
}

// TeamReposJSON is the canonical computed-repos JSON (MetaComputedRepos).
func TeamReposJSON(rs []TeamRepo) string {
	type tr struct {
		RepoID     int64  `json:"repo_id"`
		Permission string `json:"permission"`
	}
	out := []tr{}
	for _, r := range slices.SortedFunc(slices.Values(rs), func(a, b TeamRepo) int { return cmp.Compare(a.RepoID, b.RepoID) }) {
		out = append(out, tr(r))
	}
	return jsonString(out)
}

// observed: the hash binds the edge, its live role (and team membership
// state), and for a temp team the team id, so a recreated team or a changed
// role reads back differently. Everything else is attributes.
func (st state) observed(t providers.Target) providers.ObservedState {
	o := providers.ObservedState{Target: t, ObservedAt: time.Now().UTC(), Present: st.present,
		Attributes: map[string]string{AttrOrgMembership: st.orgMember}}
	if st.repoTags != nil {
		o.Attributes[AttrRepoTags] = jsonString(st.repoTags)
	}
	if len(st.invites) > 0 {
		o.Invitation = strconv.FormatInt(st.invites[0].ID, 10)
	}
	switch st.edge.Kind {
	case EdgeTeamMember:
		o.Attributes[AttrIDPSynced] = strconv.FormatBool(st.synced)
		o.Attributes[AttrTeamRepos] = TeamReposJSON(st.teamRepos)
		o.Attributes[AttrTeamRepoTags] = jsonString(st.reachTags)
		o.Attributes[AttrBrokerTeam] = strconv.FormatBool(st.team != nil && strings.HasPrefix(st.team.Slug, TempTeamSlugPrefix))
	case EdgeTempTeamMember:
		if st.team != nil {
			o.Attributes[AttrTeamID] = id(st.team.ID)
			o.Attributes[AttrIDPSynced] = strconv.FormatBool(st.synced)
			o.Attributes[AttrTeamOperation] = st.teamOp
			o.Attributes[AttrTeamRepoPermission] = st.teamPerm
			o.Attributes[AttrTeamExtra] = strconv.FormatBool(st.extra())
			o.Attributes[AttrTeamMembers] = strconv.Itoa(st.members)
		}
	}
	if !st.present {
		return o
	}
	idm := map[string]string{"edge": st.edge.Key(), MetaPermission: st.role}
	if st.edge.Kind != EdgeCollaborator {
		idm[MetaTeamMemberState] = st.mstate
	}
	if st.edge.Kind == EdgeTempTeamMember {
		idm[AttrTeamID] = id(st.team.ID)
	}
	maps.Copy(o.Attributes, idm)
	o.Hash = hashJSON(idm)
	return o
}

// matches: exactly the approved edge.
func (st state) matches(perm string) bool {
	switch st.edge.Kind {
	case EdgeCollaborator:
		return st.present && st.role == perm
	case EdgeTeamMember:
		return st.present && st.role == PermMember && st.mstate == "active" && !st.synced
	}
	return st.present && st.role == PermMember && st.mstate == "active" && st.brokerTeam && !st.synced && st.teamPerm == st.edge.Permission
}

// Inspect implements providers.Provider.
func (p *Provider) Inspect(ctx context.Context, t providers.Target) (providers.ObservedState, error) {
	st, err := p.read(ctx, t)
	if err != nil {
		return providers.ObservedState{}, err
	}
	return st.observed(t), nil
}

// Plan implements providers.Provider: one APPLY plus its REVOKE rollback.
func (p *Provider) Plan(_ context.Context, req providers.ApprovedRequest, observed providers.ObservedState) (providers.Plan, error) {
	e, err := p.edge(req.Target, true)
	if err != nil {
		return providers.Plan{}, err
	}
	if err := CheckEntitlement(e, req.Entitlement); err != nil {
		return providers.Plan{}, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	}
	op := providers.Operation{Kind: providers.OpApply, Target: req.Target, Entitlement: req.Entitlement,
		ApprovedDiffHash: req.ApprovedDiffHash, PrincipalID: req.Target.PrincipalID, Precondition: observed,
		RetryClass: providers.RetryTransient}
	rb := op
	rb.Kind = providers.OpRevoke
	return providers.Plan{GrantID: req.GrantID, ApprovedDiffHash: req.ApprovedDiffHash,
		Operations: []providers.Operation{op}, Rollback: []providers.Operation{rb}}, nil
}

// Preflight implements providers.Provider: a fresh readback of the target.
func (p *Provider) Preflight(ctx context.Context, plan providers.Plan) (providers.Evidence, error) {
	if len(plan.Operations) == 0 {
		return providers.Evidence{}, perm("empty plan")
	}
	o, err := p.Inspect(ctx, plan.Operations[0].Target)
	if err != nil {
		return providers.Evidence{}, err
	}
	return providers.Evidence{Observed: o, Digest: hashJSON(map[string]any{"edge": o.Target.EdgeKey, "present": o.Present, "hash": o.Hash,
		"invitation": o.Invitation})}, nil
}

func (p *Provider) checkOp(op providers.Operation) (Edge, error) {
	e, err := p.edge(op.Target, true)
	if err != nil {
		return e, err
	}
	if err := CheckEntitlement(e, op.Entitlement); err != nil {
		return e, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	}
	return e, nil
}

// activeMember re-reads the org membership right before a team write.
func (p *Provider) activeMember(ctx context.Context, e Edge) error {
	s, err := p.orgMembership(ctx, e.Org, e.User)
	switch {
	case err != nil:
		return err
	case s != "active":
		return fmt.Errorf("github: org %d user %d (%s): %w", e.Org, e.User, s, ErrOrgMembership)
	}
	return nil
}

// Apply implements providers.Provider from a fresh readback:
//   - collaborator: present, or any open invitation for the user, is never
//     written over (the PUT upserts: GH-011, T-15). A 204 is APPLIED (org
//     member added directly), a 201 INVITED with the invitation id.
//   - existing team: an IdP-synced team is refused; a present membership is
//     NOOP; the user must be an active org member (else ErrOrgMembership).
//   - temp team: active org member; the team is created (secret, root,
//     description BrokerMarker+op) when absent, else must carry broker
//     evidence and reach nothing but the key repo at the key permission;
//     the repo is added only when missing; then the membership.
func (p *Provider) Apply(ctx context.Context, op providers.Operation) (providers.OperationResult, error) {
	noop := providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}
	applied := providers.OperationResult{Outcome: providers.OutcomeApplied}
	e, err := p.checkOp(op)
	if err != nil {
		return providers.OperationResult{}, err
	}
	st, err := p.read(ctx, op.Target)
	if err != nil {
		return providers.OperationResult{}, err
	}
	switch e.Kind {
	case EdgeCollaborator:
		switch {
		case st.present:
			return noop, nil
		case len(st.invites) > 0:
			return providers.OperationResult{}, perm("user %d has an open invitation on repo %d: never written over", e.User, e.Repo)
		}
		inv, err := p.api.AddCollaborator(ctx, e.Org, e.Repo, e.User, op.Entitlement.Permission)
		if err != nil {
			return providers.OperationResult{}, err
		}
		if inv != 0 {
			return providers.OperationResult{Outcome: providers.OutcomeInvited, InvitationID: id(inv)}, nil
		}
		return applied, nil
	case EdgeTeamMember:
		switch {
		case st.synced:
			return providers.OperationResult{}, perm("team %d is IdP synced: never mutated (GH-019)", e.Team)
		case strings.HasPrefix(st.team.Slug, TempTeamSlugPrefix):
			return providers.OperationResult{}, perm("team %d is a broker temp team: request it as a temp team (Codex P4 H7)", e.Team)
		case st.present:
			return noop, nil
		}
		if err := p.activeMember(ctx, e); err != nil {
			return providers.OperationResult{}, err
		}
		if err := p.api.AddTeamMember(ctx, e.Org, e.Team, e.User); err != nil {
			return providers.OperationResult{}, err
		}
		return applied, nil
	}
	if st.present {
		return noop, nil
	}
	if err := p.activeMember(ctx, e); err != nil {
		return providers.OperationResult{}, err
	}
	team := st.team
	// The worker passes the readback of its recheck as op.Precondition: the
	// team it proved ours (by immutable id) must be the one written to now.
	if want := op.Precondition.Attributes[AttrTeamID]; (team == nil && want != "") || (team != nil && id(team.ID) != want) {
		return providers.OperationResult{}, perm("temp team for repo %d at %s changed since the recheck", e.Repo, e.Permission)
	}
	if team != nil && st.synced {
		return providers.OperationResult{}, perm("temp team %s is IdP synced: never mutated", team.Slug)
	}
	if team == nil {
		t, err := p.api.CreateTeam(ctx, e.Org, TempTeamSlug(e.Repo, e.Permission),
			"LeaseGate temporary team; managed by LeaseGate, do not edit. "+BrokerMarker+op.ID.String())
		if err != nil {
			return providers.OperationResult{}, err
		}
		team = &t
	} else if !st.brokerTeam || st.extra() || (st.teamPerm != "" && st.teamPerm != e.Permission) {
		return providers.OperationResult{}, perm("team %s lacks broker evidence or reaches more than repo %d at %s",
			team.Slug, e.Repo, e.Permission)
	}
	if st.teamPerm == "" {
		if err := p.api.SetTeamRepo(ctx, e.Org, team.ID, e.Repo, e.Permission); err != nil {
			return providers.OperationResult{}, err
		}
	}
	if err := p.api.AddTeamMember(ctx, e.Org, team.ID, e.User); err != nil {
		return providers.OperationResult{}, err
	}
	return applied, nil
}

// VerifyApply implements providers.Provider. For an invited collaborator the
// worker passes the recorded invitation id in op.Precondition.Invitation
// (ADR-0019): while that invitation is open it is attributed to op. Once it
// is gone GitHub offers no attributable acceptance evidence: a collaborator
// then present may be an administrator's independent add, so it is never
// attributed (the worker holds it AMBIGUOUS for review; Codex P4 H5).
func (p *Provider) VerifyApply(ctx context.Context, op providers.Operation) (providers.Verification, error) {
	e, err := p.checkOp(op)
	if err != nil {
		return providers.Verification{}, err
	}
	st, err := p.read(ctx, op.Target)
	if err != nil {
		return providers.Verification{}, err
	}
	o := st.observed(op.Target)
	if inv := op.Precondition.Invitation; inv != "" && e.Kind == EdgeCollaborator && op.ID != uuid.Nil {
		if slices.ContainsFunc(st.invites, func(i Invitation) bool { return id(i.ID) == inv }) {
			o.Invitation, o.CreatedByOperation = inv, op.ID
		}
	}
	return providers.Verification{Present: o.Present, MatchesExpected: st.matches(op.Entitlement.Permission), Observed: o}, nil
}

// Revoke implements providers.Provider: removes the edge only when its live
// role is the approved one (team: member, active); absent is a no-op. An
// IdP-synced team and a temp team without broker evidence are refused.
// Effective access through other teams, the org or its base permission is
// not touched (reported, not removed).
func (p *Provider) Revoke(ctx context.Context, op providers.Operation) (providers.OperationResult, error) {
	noop := providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}
	e, err := p.checkOp(op)
	if err != nil {
		return providers.OperationResult{}, err
	}
	st, err := p.read(ctx, op.Target)
	switch {
	case err != nil:
		return providers.OperationResult{}, err
	case !st.present:
		return noop, nil
	}
	switch e.Kind {
	case EdgeCollaborator:
		if st.role != op.Entitlement.Permission {
			return providers.OperationResult{}, perm("collaborator role changed to %q out of band: never removed", st.role)
		}
		err = p.api.RemoveCollaborator(ctx, e.Org, e.Repo, e.User)
	case EdgeTeamMember:
		if st.synced || st.role != PermMember {
			return providers.OperationResult{}, perm("team %d membership is IdP synced or its role changed: never removed", e.Team)
		}
		err = p.api.RemoveTeamMember(ctx, e.Org, e.Team, e.User)
	default:
		if !st.brokerTeam || st.synced || st.role != PermMember {
			return providers.OperationResult{}, perm("temp team %s lacks broker evidence, is IdP synced or the role changed", st.team.Slug)
		}
		err = p.api.RemoveTeamMember(ctx, e.Org, st.team.ID, e.User)
	}
	if err != nil {
		return providers.OperationResult{}, err
	}
	return providers.OperationResult{Outcome: providers.OutcomeApplied}, nil
}

// VerifyRevoke implements providers.Provider.
func (p *Provider) VerifyRevoke(ctx context.Context, op providers.Operation) (providers.Verification, error) {
	st, err := p.read(ctx, op.Target)
	if err != nil {
		return providers.Verification{}, err
	}
	o := st.observed(op.Target)
	return providers.Verification{Present: o.Present, MatchesExpected: !o.Present, Observed: o}, nil
}

// CancelInvitation implements providers.Provider: deletes invitationID only
// when it is an open invitation for the key's user on the key's repo.
// Already gone is NOOP (it may have been accepted: the caller reads back).
func (p *Provider) CancelInvitation(ctx context.Context, op providers.Operation, invitationID string) (providers.OperationResult, error) {
	e, err := p.edge(op.Target, false)
	if err != nil {
		return providers.OperationResult{}, err
	}
	inv, err := strconv.ParseInt(invitationID, 10, 64)
	if e.Kind != EdgeCollaborator || err != nil {
		return providers.OperationResult{}, perm("invitation %q on %s", invitationID, e.Key())
	}
	is, err := p.api.Invitations(ctx, e.Org, e.Repo)
	if err != nil {
		return providers.OperationResult{}, err
	}
	if !slices.ContainsFunc(is, func(i Invitation) bool { return i.ID == inv && i.UserID == e.User }) {
		return providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}, nil
	}
	if err := p.api.DeleteInvitation(ctx, e.Org, e.Repo, inv); err != nil {
		return providers.OperationResult{}, err
	}
	return providers.OperationResult{Outcome: providers.OutcomeApplied}, nil
}

// TempTeamPrefix is the edge key prefix of every member edge of the temp
// team for (repo, perm): github/<org>/repo/<repo>/temp-team/<perm>/member/.
func TempTeamPrefix(e Edge) string {
	return RepoKey(e.Org, e.Repo) + "/temp-team/" + e.Permission + "/member/"
}

// Retention reasons of CleanupTempTeam.
const (
	RetainEvidence = "broker evidence missing or not the creator operation"
	RetainExternal = "members, child teams or other repositories present"
	RetainSynced   = "team is IdP synced"
)

// CleanupTempTeam deletes the target's temp team only when it is team
// teamID (the immutable id the caller bound to creatorOp), carries broker
// evidence naming creatorOp (the caller proved it is one of its own APPLY
// operations), is not IdP synced, is a root team without child teams or
// members and reaches no repository but the key's. deleted is true once readback shows
// no team; otherwise retained names why.
func (p *Provider) CleanupTempTeam(ctx context.Context, t providers.Target, creatorOp uuid.UUID, teamID int64) (deleted bool, retained string, err error) {
	st, err := p.read(ctx, t)
	switch {
	case err != nil:
		return false, "", err
	case st.edge.Kind != EdgeTempTeamMember:
		return false, "", perm("%s is not a temp team edge", t.EdgeKey)
	case st.team == nil:
		return true, "", nil
	case !st.brokerTeam || st.teamOp != creatorOp.String() || st.team.ID != teamID:
		return false, RetainEvidence, nil
	case st.synced:
		return false, RetainSynced, nil
	case st.members > 0 || st.present || st.extra():
		return false, RetainExternal, nil
	}
	if err := p.api.DeleteTeam(ctx, st.edge.Org, st.team.ID); err != nil {
		return false, "", err
	}
	after, err := p.api.Team(ctx, st.edge.Org, st.team.ID)
	return err == nil && after == nil, "", err
}

// TempTeamMembers lists, per broker temp team of the org (by its member
// edge prefix, TempTeamPrefix), the user ids of its members. Read-only.
func (p *Provider) TempTeamMembers(ctx context.Context, org int64) (map[string][]int64, error) {
	ts, err := p.api.Teams(ctx, org)
	if err != nil {
		return nil, err
	}
	out := map[string][]int64{}
	for _, t := range ts {
		e, ok := tempEdge(org, t)
		if !ok {
			continue
		}
		ms, err := p.api.TeamMembers(ctx, org, t.ID)
		if err != nil {
			return nil, err
		}
		out[TempTeamPrefix(e)] = ms
	}
	return out, nil
}

// tempEdge parses a broker temp team (evidence and slug) into its edge shape (User 0).
func tempEdge(org int64, t Team) (Edge, bool) {
	rest, ok := strings.CutPrefix(t.Slug, TempTeamSlugPrefix)
	if !ok || BrokerOperation(&t) == "" {
		return Edge{}, false
	}
	r, pm, ok := strings.Cut(rest, "-")
	repo, okID := parseID(r)
	if !ok || !okID || !ValidPermission(pm) {
		return Edge{}, false
	}
	return Edge{Kind: EdgeTempTeamMember, Org: org, Repo: repo, Permission: pm}, true
}

func (p *Provider) scopeOrg(scope providers.Scope) (int64, error) {
	org, err := ParseOrgKey(scope.ScopeKey)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	}
	return org, nil
}

func ids(xs []int64) string {
	s := slices.Sorted(slices.Values(xs))
	if s == nil {
		s = []int64{}
	}
	return jsonString(s)
}

// Installations lists the App's org installations (pending scopes, GH-002).
func (p *Provider) Installations(ctx context.Context) ([]Installation, error) {
	return p.api.Installations(ctx)
}

// DiscoverPageSize is the number of repositories or teams one discovery chunk reads, each with its own
// invitation and collaborator, or sync, repository and membership reads. ponytail: a chunk re-lists the org's
// repositories or teams to find its page (cursor: the last id read), and one team's members are read in one
// chunk; page the listings and the members through the API if an org outgrows that.
const DiscoverPageSize = 20

// discoverCursor is the position of the next chunk: repositories or teams, after the last id read.
type discoverCursor struct {
	Teams bool  `json:"t,omitempty"`
	After int64 `json:"a,omitempty"`
}

// Discover implements providers.Provider for one approved org: the org (active member ids) in the first chunk,
// then every repository (tags: custom properties and topics; open invitee ids), every team (parent, sync
// status, computed repos, broker evidence), and as edges every direct collaborator, every team membership and
// every broker temp team membership, DiscoverPageSize repositories or teams per chunk. Read-only.
func (p *Provider) Discover(ctx context.Context, scope providers.Scope, cursor string) ([]providers.Resource, string, error) {
	org, err := p.scopeOrg(scope)
	if err != nil {
		return nil, "", err
	}
	var c discoverCursor
	var out []providers.Resource
	if cursor == "" {
		o, err := p.api.Org(ctx, org)
		if err != nil {
			return nil, "", err
		}
		members, err := p.api.OrgMembers(ctx, org)
		if err != nil {
			return nil, "", err
		}
		out = append(out, providers.Resource{Key: OrgKey(org), Kind: "resource", ProviderIDs: map[string]string{IDID: id(org), IDNodeID: o.NodeID,
			IDLogin: o.Login}, Tags: map[string]string{}, Metadata: map[string]string{MetaMemberIDs: ids(members)}})
	} else if err := json.Unmarshal([]byte(cursor), &c); err != nil || c.After < 0 {
		return nil, "", perm("unusable discovery cursor")
	}
	more := false
	if c.Teams {
		c.After, more, err = p.discoverTeams(ctx, org, c.After, &out)
	} else if c.After, more, err = p.discoverRepos(ctx, org, c.After, &out); err == nil && !more {
		c, more = discoverCursor{Teams: true}, true
	}
	switch {
	case err != nil:
		return nil, "", err
	case !more:
		return out, "", nil
	}
	b, _ := json.Marshal(c) // bool and int: cannot fail
	return out, string(b), nil
}

// pageAfter sorts items by id and returns up to DiscoverPageSize of them after the id after, the last id
// returned (after when none) and whether more follow.
func pageAfter[T any](items []T, id func(T) int64, after int64) (page []T, last int64, more bool) {
	slices.SortFunc(items, func(a, b T) int { return cmp.Compare(id(a), id(b)) })
	for _, it := range items {
		if id(it) > after {
			page = append(page, it)
		}
	}
	if more = len(page) > DiscoverPageSize; more {
		page = page[:DiscoverPageSize]
	}
	if len(page) > 0 {
		after = id(page[len(page)-1])
	}
	return page, after, more
}

func (p *Provider) discoverRepos(ctx context.Context, org, after int64, out *[]providers.Resource) (int64, bool, error) {
	all, err := p.api.Repos(ctx, org)
	if err != nil {
		return 0, false, err
	}
	repos, last, more := pageAfter(all, func(r Repo) int64 { return r.ID }, after)
	for _, r := range repos {
		is, err := p.api.Invitations(ctx, org, r.ID)
		if err != nil {
			return 0, false, err
		}
		var invitees []int64
		for _, i := range is {
			invitees = append(invitees, i.UserID)
		}
		*out = append(*out, providers.Resource{Key: RepoKey(org, r.ID), Kind: "resource", ParentKeys: []string{OrgKey(org)},
			ProviderIDs: map[string]string{IDID: id(r.ID), IDNodeID: r.NodeID, IDName: r.Owner + "/" + r.Name}, Tags: RepoTags(r),
			Metadata: map[string]string{MetaPendingInvitees: ids(invitees)}})
		cs, err := p.api.Collaborators(ctx, org, r.ID)
		if err != nil {
			return 0, false, err
		}
		for _, c := range cs {
			e := Edge{Kind: EdgeCollaborator, Org: org, Repo: r.ID, User: c.UserID}
			*out = append(*out, edgeResource(e, map[string]string{MetaPermission: c.Role}))
		}
	}
	return last, more, nil
}

func (p *Provider) discoverTeams(ctx context.Context, org, after int64, out *[]providers.Resource) (int64, bool, error) {
	all, err := p.api.Teams(ctx, org)
	if err != nil {
		return 0, false, err
	}
	teams, last, more := pageAfter(all, func(t Team) int64 { return t.ID }, after)
	for _, t := range teams {
		synced, err := p.api.TeamIDPSynced(ctx, org, t.ID)
		if err != nil {
			return 0, false, err
		}
		computed, err := p.computedRepos(ctx, org, &t)
		if err != nil {
			return 0, false, err
		}
		te, broker := tempEdge(org, t)
		parent := ""
		if t.ParentID != 0 {
			parent = id(t.ParentID)
		}
		*out = append(*out, providers.Resource{Key: TeamKey(org, t.ID), Kind: "resource", ParentKeys: []string{OrgKey(org)},
			ProviderIDs: map[string]string{IDID: id(t.ID), IDNodeID: t.NodeID, IDName: t.Slug}, Tags: map[string]string{},
			Metadata: map[string]string{MetaTeamSlug: t.Slug, MetaParentTeamID: parent, MetaIDPSynced: strconv.FormatBool(synced),
				MetaComputedRepos: TeamReposJSON(computed), MetaBrokerCreated: strconv.FormatBool(broker)}})
		us, err := p.api.TeamMembers(ctx, org, t.ID)
		if err != nil {
			return 0, false, err
		}
		for _, u := range us {
			m, err := p.api.TeamMembership(ctx, org, t.ID, u)
			if err != nil {
				return 0, false, err
			}
			if m == nil {
				continue // left since listing
			}
			e := Edge{Kind: EdgeTeamMember, Org: org, Team: t.ID, User: u}
			if broker {
				e = te
				e.User = u
			}
			*out = append(*out, edgeResource(e, map[string]string{MetaPermission: m.Role, MetaTeamMemberState: m.State}))
		}
	}
	return last, more, nil
}

func edgeResource(e Edge, md map[string]string) providers.Resource {
	return providers.Resource{Key: e.Key(), Kind: "edge", ParentKeys: e.ParentKeys(), ProviderIDs: map[string]string{},
		Tags: map[string]string{}, Metadata: md}
}

// Reconcile implements providers.Provider, read-only: every broker temp team
// that reaches another repository or has a child team (GITHUB_TEMP_TEAM_EXTERNAL),
// and every open invitation without a known issuer is left to the worker,
// which knows its own (owned edges, members and invitations: githubDrift).
func (p *Provider) Reconcile(ctx context.Context, scope providers.Scope) ([]providers.Difference, error) {
	org, err := p.scopeOrg(scope)
	if err != nil {
		return nil, err
	}
	ts, err := p.api.Teams(ctx, org)
	if err != nil {
		return nil, err
	}
	var out []providers.Difference
	for _, t := range ts {
		e, ok := tempEdge(org, t)
		if !ok {
			continue
		}
		rs, err := p.api.TeamRepos(ctx, org, t.ID)
		if err != nil {
			return nil, err
		}
		ch, err := p.api.ChildTeams(ctx, org, t.ID)
		if err != nil {
			return nil, err
		}
		st := state{edge: e, teamRepos: rs, children: len(ch)}
		if !st.extra() {
			continue
		}
		attrs := map[string]string{MetaTeamSlug: t.Slug, AttrTeamRepos: TeamReposJSON(rs), "child_teams": ids(ch)}
		out = append(out, providers.Difference{EdgeKey: TeamKey(org, t.ID), Kind: DriftTempTeamExternal,
			Observed: providers.ObservedState{Present: true, Attributes: attrs, Hash: hashJSON(attrs), ObservedAt: time.Now().UTC()}})
	}
	return out, nil
}

// IsOrgMembershipError reports the ErrOrgMembership refusal.
func IsOrgMembershipError(err error) bool { return errors.Is(err, ErrOrgMembership) }
