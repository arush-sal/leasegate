package jobs

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// GitHub worker hooks (Phase 4, ADR-0019). An edge's canonical parents are
// the org and the repo or team (guard); the user is checked through the
// beneficiary's github identity mapping (GH-012), and the broker temp team,
// which is not a parent, is checked on every readback before a write.

// TopicGitHubAdminAction alerts administrators to a GitHub prerequisite only
// they can resolve (org membership, org policy, IdP-synced team): LeaseGate
// never resolves it itself (GH-017/018/020/021).
const TopicGitHubAdminAction = "github.admin_action_required"

// GitHubInstallation is the github.Client installation lookup: the approved
// org scope's external_id, nothing else (spec 9.4 item 1).
func GitHubInstallation(q *db.Queries) github.InstallationFunc {
	return func(ctx context.Context, org int64) (int64, error) {
		row, err := q.GitHubOrgScope(ctx, github.OrgKey(org))
		switch {
		case noRows(err):
			return 0, fmt.Errorf("%w: github org %d is not approved", ErrPermanent, org)
		case err != nil:
			return 0, err
		case row.ExternalID == nil:
			return 0, fmt.Errorf("%w: github org %d has no installation id", ErrPermanent, org)
		}
		n, err := strconv.ParseInt(*row.ExternalID, 10, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%w: github org %d installation id %q", ErrPermanent, org, *row.ExternalID)
		}
		return n, nil
	}
}

// githubTarget completes a github target: parents from the key, and the
// principal is the key's user id when the beneficiary has a github mapping
// naming it (active or revoked: revocation needs it), else "" (every write
// is refused).
func githubTarget(ctx context.Context, q *db.Queries, req db.Request, t *providers.Target) error {
	e, err := github.ParseEdgeKey(t.EdgeKey)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPermanent, err)
	}
	if len(t.ResourceKeys) == 0 {
		t.ResourceKeys = e.ParentKeys()
	}
	m, err := q.GitHubPrincipal(ctx, db.GitHubPrincipalParams{IdentityID: req.BeneficiaryID, PrincipalID: strconv.FormatInt(e.User, 10)})
	switch {
	case noRows(err):
		t.PrincipalID = ""
		return nil
	case err != nil:
		return err
	}
	t.PrincipalID = m.ProviderPrincipalID
	return nil
}

// githubMapped requires the beneficiary's github mapping to the key's user
// to be active now and to name principal (ID-003, GH-012).
func githubMapped(ctx context.Context, q *db.Queries, req db.Request, t providers.Target, principal string) (domain.ReasonCode, error) {
	e, err := github.ParseEdgeKey(t.EdgeKey)
	if err != nil {
		return domain.ReasonExternalPrerequisite, nil
	}
	user := strconv.FormatInt(e.User, 10)
	m, err := q.GitHubPrincipal(ctx, db.GitHubPrincipalParams{IdentityID: req.BeneficiaryID, PrincipalID: user})
	switch {
	case noRows(err) || (err == nil && (m.Status != "active" || principal != user || m.ProviderPrincipalID != user)):
		return domain.ReasonExternalPrerequisite, nil // the user must link their GitHub account
	case err != nil:
		return "", err
	}
	return "", nil
}

// githubPrepare runs before the guard at preflight: the mapping, and the
// edge's resources row so the guard sees its parents.
func (w *Worker) githubPrepare(ctx context.Context, q *db.Queries, req db.Request, t providers.Target) (domain.ReasonCode, error) {
	if reason, err := githubMapped(ctx, q, req, t, t.PrincipalID); reason != "" || err != nil {
		return reason, err
	}
	return "", q.EnsureEdgeResource(ctx, db.EnsureEdgeResourceParams{Provider: string(domain.ProviderGitHub), Key: t.EdgeKey,
		ParentKeys: t.ResourceKeys})
}

// githubCheck is the GitHub-specific gate on a readback obs, at preflight
// and again immediately before every APPLY write:
//   - the org is still approved with a valid config, its installation has not
//     changed (GITHUB_INSTALLATION_CHANGED), and the config allows the
//     permission on the repo (GH-005/006) and temp teams (GH-008);
//   - the repo does not carry the protect tag now (custom property or topic);
//   - an IdP-synced team is never mutated (T-19, GH-019);
//   - team paths need an active org member; a direct collaborator who is not
//     one needs allow_outside_collaborators (T-20, GH-017/018);
//   - an open invitation we did not record blocks a collaborator write;
//   - an existing team must not be a broker temp team, must reach every
//     requested repo at an allowed permission, and its complete live
//     computed scope must be the one the approval bound (Codex P4 H1);
//   - a present temp team must be ours by its immutable id, exact,
//     repo-only, not IdP synced and not excluded by an admin (H2/H3/H4).
func (w *Worker) githubCheck(ctx context.Context, q *db.Queries, req db.Request, t providers.Target, ent domain.Entitlement,
	obs providers.ObservedState) (domain.ReasonCode, error) {
	e, err := github.ParseEdgeKey(t.EdgeKey)
	if err != nil || github.CheckEntitlement(e, ent) != nil {
		return domain.ReasonScopeConflict, nil
	}
	orgKey := github.OrgKey(e.Org)
	row, err := q.GitHubOrgScope(ctx, orgKey)
	switch {
	case noRows(err):
		return domain.ReasonScopeConflict, nil
	case err != nil:
		return "", err
	}
	var cfg github.OrgConfig
	if json.Unmarshal(row.GithubConfig, &cfg) != nil || cfg.Validate() != nil {
		return domain.ReasonScopeConflict, nil
	}
	changed, err := q.OpenDriftExists(ctx, db.OpenDriftExistsParams{Provider: string(domain.ProviderGitHub), EdgeKey: orgKey,
		Kind: github.DriftInstallationChanged})
	if err != nil || changed {
		return domain.ReasonScopeConflict, err
	}
	if githubTagged(row, obs) {
		return domain.ReasonProtectedTerraform, nil
	}
	member := obs.Attributes[github.AttrOrgMembership] == "active"
	switch e.Kind {
	case github.EdgeCollaborator:
		switch {
		case !cfg.Allows(e.Repo, ent.Permission):
			return domain.ReasonScopeConflict, nil
		case !member && !cfg.AllowOutsideCollaborators:
			return domain.ReasonExternalPrerequisite, nil
		case !obs.Present && obs.Invitation != "":
			return domain.ReasonExternalPrerequisite, nil // someone else's open invitation (GH-009)
		}
	case github.EdgeTeamMember:
		if obs.Attributes[github.AttrIDPSynced] != "false" {
			return domain.ReasonOwnershipUnknown, nil
		}
		if obs.Attributes[github.AttrBrokerTeam] != "false" {
			return domain.ReasonScopeConflict, nil // a broker temp team is only requested as one (H7)
		}
		a, err := q.GetApprovalByRequest(ctx, req.ID)
		switch {
		case noRows(err):
			return domain.ReasonScopeConflict, nil
		case err != nil:
			return "", err
		case a.Decision != "APPROVE" || a.IamReviewDigest == nil || *a.IamReviewDigest != github.TeamScopeDigest(obs.Attributes[github.AttrTeamRepos]):
			return domain.ReasonScopeConflict, nil // the team's scope changed since approval: a new approval is needed
		}
		if reason := githubReachDenied(cfg, row, obs); reason != "" {
			return reason, nil
		}
		var reach []repoReach
		_ = json.Unmarshal([]byte(obs.Attributes[github.AttrTeamRepos]), &reach) // githubReachDenied parsed it
		for _, rk := range ent.GitHub.Repos {
			_, repo, _ := github.ParseRepoKey(rk) // CheckEntitlement parsed it
			if !slices.ContainsFunc(reach, func(r repoReach) bool { return r.RepoID == repo }) {
				return domain.ReasonScopeConflict, nil
			}
		}
		if !member && !obs.Present {
			return domain.ReasonExternalPrerequisite, nil
		}
	case github.EdgeTempTeamMember:
		if !cfg.AllowTempTeams || !cfg.Allows(e.Repo, e.Permission) {
			return domain.ReasonScopeConflict, nil
		}
		if !member && !obs.Present {
			return domain.ReasonExternalPrerequisite, nil
		}
		if obs.Attributes[github.AttrTeamID] != "" {
			if obs.Attributes[github.AttrTeamExtra] == "true" ||
				(obs.Attributes[github.AttrTeamRepoPermission] != "" && obs.Attributes[github.AttrTeamRepoPermission] != e.Permission) {
				return domain.ReasonScopeConflict, nil
			}
			if denied, err := githubTempTeamDenied(ctx, q, e, obs); denied != nil || err != nil {
				return guardReason(denied), err
			}
		}
	}
	return "", nil
}

// repoReach is one entry of github.AttrTeamRepos.
type repoReach struct {
	RepoID     int64  `json:"repo_id"`
	Permission string `json:"permission"`
}

// githubReachDenied checks every repository an existing team reaches on a
// fresh readback, not only the requested ones: each must be allowlisted at
// the team's permission (GH-005/006) and its live tags must be present and
// lack the org's protect tag (TF-001). Missing tags fail closed.
func githubReachDenied(cfg github.OrgConfig, row db.GitHubOrgScopeRow, obs providers.ObservedState) domain.ReasonCode {
	var reach []repoReach
	if json.Unmarshal([]byte(obs.Attributes[github.AttrTeamRepos]), &reach) != nil {
		return domain.ReasonScopeConflict
	}
	var tags map[string]map[string]string
	_ = json.Unmarshal([]byte(obs.Attributes[github.AttrTeamRepoTags]), &tags) // absent or malformed: no tags, fail closed below
	for _, r := range reach {
		if !cfg.Allows(r.RepoID, r.Permission) {
			return domain.ReasonScopeConflict
		}
	}
	for _, r := range reach {
		t, ok := tags[strconv.FormatInt(r.RepoID, 10)]
		if !ok || row.ProtectTagKey == nil || row.ProtectTagValue == nil {
			return domain.ReasonOwnershipUnknown
		}
		if v, ok := t[*row.ProtectTagKey]; ok && v == *row.ProtectTagValue {
			return domain.ReasonProtectedTerraform
		}
	}
	return ""
}

// githubTagged evaluates the org's protect tag on the live repo tags of a
// fresh readback: a property or topic added since discovery forbids the
// mutation before cached evidence notices (TF-001, ADR-0012).
func githubTagged(row db.GitHubOrgScopeRow, obs providers.ObservedState) bool {
	if row.ProtectTagKey == nil || row.ProtectTagValue == nil {
		return true // CHECKed for approved scopes; fail closed anyway
	}
	var tags map[string]string
	_ = json.Unmarshal([]byte(obs.Attributes[github.AttrRepoTags]), &tags) // absent (team edge): no repo tags
	v, ok := tags[*row.ProtectTagKey]
	return ok && v == *row.ProtectTagValue
}

// githubBlockAlert is the extra write of a github block whose prerequisite
// only an administrator can resolve: an outbox alert (never an invitation).
func githubBlockAlert(g db.Grant, reason domain.ReasonCode, cause string) func(context.Context, *db.Queries) error {
	return func(ctx context.Context, q *db.Queries) error {
		if g.Provider != string(domain.ProviderGitHub) || (reason != domain.ReasonExternalPrerequisite && reason != domain.ReasonOwnershipUnknown) {
			return nil
		}
		_, err := audit.Emit(ctx, q, audit.Message{Topic: TopicGitHubAdminAction, Key: g.ID.String(),
			Payload: map[string]any{"grant_id": g.ID, "edge_key": g.EdgeKey, "reason": reason, "detail": cause}})
		return err
	}
}

// githubBeforeApply re-checks, immediately before every APPLY write (retries
// too), the mapping and principal recorded on the operation and githubCheck.
func (w *Worker) githubBeforeApply(ctx context.Context, q *db.Queries, t providers.Target, ent domain.Entitlement, req db.Request,
	opRow db.ProviderOperation, obs providers.ObservedState) (domain.ReasonCode, error) {
	principal, err := postPrincipal(opRow)
	if err != nil {
		return "", err
	}
	if principal != t.PrincipalID {
		return domain.ReasonExternalPrerequisite, nil
	}
	if reason, err := githubMapped(ctx, q, req, t, principal); reason != "" || err != nil {
		return reason, err
	}
	return w.githubCheck(ctx, q, req, t, ent, obs)
}

// githubTempTeamDenied refuses any mutation of a present temp team (obs)
// that is IdP synced, explicitly EXCLUDED or tag protected as a discovered
// team resource (an exclusion overrides broker ownership), or that is not
// the team one of our APPLY operations created: its immutable id must be the
// team id recorded on that operation's verified assignment (Codex P4 H2/H3/H4).
func githubTempTeamDenied(ctx context.Context, q *db.Queries, e github.Edge, obs providers.ObservedState) (error, error) {
	team := obs.Attributes[github.AttrTeamID]
	n, err := strconv.ParseInt(team, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: temp team id %q", guard.ErrOwnershipUnknown, team), nil
	}
	if obs.Attributes[github.AttrIDPSynced] != "false" {
		return fmt.Errorf("%w: temp team %s is IdP synced", guard.ErrOwnershipUnknown, team), nil
	}
	key := github.TeamKey(e.Org, n)
	ev, err := q.OwnershipEvidence(ctx, key)
	switch {
	case err != nil && !noRows(err):
		return nil, err
	case err == nil && ev.AdminSelection != nil && *ev.AdminSelection != "MANAGEABLE":
		return fmt.Errorf("%w: %q is %s by an administrator", guard.ErrOwnershipUnknown, key, *ev.AdminSelection), nil
	}
	// The protect tag is reported only after every ownership check passed: force revoke may
	// override a tag (ErrProtectedTerraform) but must never skip the exclusion or creator proof.
	tagged := err == nil && ev.TagProtected
	op, err := uuid.Parse(obs.Attributes[github.AttrTeamOperation])
	if err != nil {
		return fmt.Errorf("%w: temp team %s has no broker evidence", guard.ErrOwnershipUnknown, team), nil
	}
	ours, err := q.GitHubApplyOperation(ctx, db.GitHubApplyOperationParams{ID: op, Prefix: github.TempTeamPrefix(e), TeamID: team})
	switch {
	case err != nil:
		return nil, err
	case !ours:
		return fmt.Errorf("%w: temp team %s is not the team operation %s created", guard.ErrOwnershipUnknown, team, op), nil
	case tagged:
		return fmt.Errorf("%w: %q", guard.ErrProtectedTerraform, key), nil
	}
	return nil, nil
}

// githubFreshProtected is the revocation-side fresh protect-tag check on
// obs, plus githubTempTeamDenied for a present temp team.
func githubFreshProtected(ctx context.Context, q *db.Queries, edgeKey string, obs providers.ObservedState) (denied, err error) {
	e, err := github.ParseEdgeKey(edgeKey)
	if err != nil {
		return nil, nil
	}
	row, err := q.GitHubOrgScope(ctx, github.OrgKey(e.Org))
	switch {
	case noRows(err):
		return fmt.Errorf("%w: org %q is not approved", guard.ErrOwnershipUnknown, github.OrgKey(e.Org)), nil
	case err != nil:
		return nil, err
	}
	// Ownership findings first, protect tags last (see githubTempTeamDenied).
	var teamDenied error
	if e.Kind == github.EdgeTempTeamMember && obs.Attributes[github.AttrTeamID] != "" {
		if teamDenied, err = githubTempTeamDenied(ctx, q, e, obs); err != nil {
			return nil, err
		}
		if teamDenied != nil && !errors.Is(teamDenied, guard.ErrProtectedTerraform) {
			return teamDenied, nil
		}
	}
	if githubTagged(row, obs) {
		return fmt.Errorf("%w: repository of %q carries the protect tag at GitHub", guard.ErrProtectedTerraform, edgeKey), nil
	}
	return teamDenied, nil
}

// githubTeamLock serializes every broker write on one temp team (APPLY
// recheck through Apply, and cleanup from refcount through delete), the
// EKS entry-lock pattern; nil unlock-safe for other edges.
func (w *Worker) githubTeamLock(ctx context.Context, edgeKey string) (*db.Queries, func(), error) {
	e, err := github.ParseEdgeKey(edgeKey)
	if err != nil || e.Kind != github.EdgeTempTeamMember {
		return w.q(), func() {}, nil
	}
	return w.advisoryLock(ctx, "github-team:", github.TempTeamPrefix(e))
}

// withInvitation passes the recorded invitation of an INVITED APPLY to the
// adapter (op.Precondition.Invitation), which attributes the accepted edge
// to op only with it (ADR-0014, ADR-0019).
func withInvitation(ctx context.Context, q *db.Queries, g db.Grant, opRow db.ProviderOperation, op providers.Operation) (providers.Operation, error) {
	if opRow.Outcome == nil || *opRow.Outcome != string(providers.OutcomeInvited) {
		return op, nil
	}
	i, err := q.GrantInvite(ctx, g.ID)
	if err != nil {
		return op, fmt.Errorf("jobs: grant %s invited without an invite row: %w", g.ID, err)
	}
	op.Precondition.Invitation = i.ProviderInvitationID
	return op, nil
}

// tempTeamCleaner is the github adapter's temp team cleanup.
type tempTeamCleaner interface {
	CleanupTempTeam(ctx context.Context, t providers.Target, creatorOp uuid.UUID, teamID int64) (bool, string, error)
}

// githubCleanup runs after a grant reached REVOKED: it deletes the temp team
// only when one of our APPLY operations created it, no other grant or live
// assignment uses it, the org and repo evidence is fresh and unprotected,
// and the adapter sees no member, child team or other repository. Best
// effort, never gating REVOKED: a kept team is GITHUB_TEMP_TEAM_RETAINED for
// review. Every deletion is audited.
func (w *Worker) githubCleanup(ctx context.Context, g db.Grant, p providers.Provider, t providers.Target) {
	c, ok := p.(tempTeamCleaner)
	e, err := github.ParseEdgeKey(g.EdgeKey)
	if !ok || t.Provider != domain.ProviderGitHub || err != nil || e.Kind != github.EdgeTempTeamMember {
		return
	}
	deleted, retained, err := w.githubCleanupTeam(ctx, g, c, p, t, e)
	if err != nil {
		w.log().Warn("github temp team cleanup skipped", "grant_id", g.ID, "error", err)
		return
	}
	err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if retained != "" {
			key := github.TempTeamPrefix(e)
			open, err := q.OpenDriftExists(ctx, db.OpenDriftExistsParams{Provider: g.Provider, EdgeKey: key, Kind: github.DriftTempTeamRetained})
			if err != nil || open {
				return err
			}
			return q.InsertDriftEvent(ctx, db.InsertDriftEventParams{Provider: g.Provider, EdgeKey: key, Kind: github.DriftTempTeamRetained,
				Expected: []byte(`{"members":0}`), Observed: jsonb(map[string]string{"reason": retained, "grant_id": g.ID.String()})})
		}
		if !deleted {
			return nil
		}
		cur, err := q.GetGrantForUpdate(ctx, g.ID)
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, q, audit.Event{EntityType: "grant", EntityID: g.ID, Action: "grant.github_temp_team_deleted",
			ActorKind: domain.ActorWorker, Origin: audit.OriginWorker, Before: viewOf(cur),
			After: map[string]any{"team_slug": github.TempTeamSlug(e.Repo, e.Permission), "deleted": true}, CorrelationID: g.ID.String(),
			OccurredAt: w.now()})
		return err
	})
	if err != nil {
		w.log().Error("github temp team cleanup not recorded", "grant_id", g.ID, "error", err)
	}
}

func (w *Worker) githubCleanupTeam(ctx context.Context, g db.Grant, c tempTeamCleaner, p providers.Provider, t providers.Target,
	e github.Edge) (bool, string, error) {
	q, unlock, err := w.githubTeamLock(ctx, g.EdgeKey)
	defer unlock()
	if err != nil {
		return false, "", err
	}
	prefix := github.TempTeamPrefix(e)
	if inUse, err := q.GitHubTempTeamInUse(ctx, db.GitHubTempTeamInUseParams{Prefix: prefix, GrantID: g.ID}); err != nil || inUse {
		return false, "", err
	}
	if gerr := w.Guard.AuthorizeInvitationCancel(ctx, t.ResourceKeys, g.EdgeKey); gerr != nil {
		return false, "", gerr
	}
	obs, err := p.Inspect(ctx, t)
	if err != nil || obs.Attributes[github.AttrTeamID] == "" {
		return err == nil, "", err
	}
	if denied, err := githubFreshProtected(ctx, q, g.EdgeKey, obs); denied != nil || err != nil {
		if err == nil && errors.Is(denied, guard.ErrOwnershipUnknown) {
			return false, github.RetainEvidence + ": " + denied.Error(), nil
		}
		return false, "", errors.Join(denied, err)
	}
	// githubFreshProtected proved the team is the one this op created (by id).
	id, _ := uuid.Parse(obs.Attributes[github.AttrTeamOperation])
	team, _ := strconv.ParseInt(obs.Attributes[github.AttrTeamID], 10, 64)
	return c.CleanupTempTeam(ctx, t, id, team)
}

// tempTeamLister is the github adapter's temp team member listing.
type tempTeamLister interface {
	TempTeamMembers(ctx context.Context, org int64) (map[string][]int64, error)
}

// githubDrift reads back every verified broker-owned edge in the org and
// reports a changed role (GITHUB_PERMISSION_CHANGED), a removed edge
// (GITHUB_ACCESS_LOST) or a team whose computed repos changed since
// verification (GITHUB_TEAM_SCOPE_CHANGED, T-18), plus every temp team
// member no grant of ours holds (GITHUB_TEMP_TEAM_EXTERNAL, T-22).
// Read-only: nothing is restored or removed (GH-022/023/024).
func (w *Worker) githubDrift(ctx context.Context, p providers.Provider, scopeKey string) ([]providers.Difference, error) {
	rows, err := w.q().GitHubOwnedAssignments(ctx, scopeKey+"/")
	if err != nil {
		return nil, err
	}
	var out []providers.Difference
	for _, r := range rows {
		obs, err := p.Inspect(ctx, providers.Target{Provider: domain.ProviderGitHub, EdgeKey: r.EdgeKey})
		switch {
		case errors.Is(err, ErrPermanent):
			continue // e.g. team deleted: its own readback reports it
		case err != nil:
			return out, err
		}
		var exp map[string]string
		_ = json.Unmarshal(r.PostState, &exp) // recorded by us; empty on error
		kind := ""
		switch {
		case !obs.Present:
			kind = github.DriftAccessLost
		case r.PostStateHash == nil || obs.Hash != *r.PostStateHash:
			kind = github.DriftPermissionChanged
		case exp[github.AttrTeamRepos] != "" && exp[github.AttrTeamRepos] != obs.Attributes[github.AttrTeamRepos]:
			kind = github.DriftTeamScopeChanged
		default:
			continue
		}
		out = append(out, providers.Difference{EdgeKey: r.EdgeKey, Kind: kind, Observed: obs,
			Expected: providers.ObservedState{Present: true, Attributes: exp}})
	}
	l, ok := p.(tempTeamLister)
	org, perr := github.ParseOrgKey(scopeKey)
	if !ok || perr != nil {
		return out, nil
	}
	teams, err := l.TempTeamMembers(ctx, org)
	if err != nil {
		return out, err
	}
	for prefix, users := range teams {
		for _, u := range users {
			key := prefix + strconv.FormatInt(u, 10)
			ours, err := w.q().GitHubEdgeOurs(ctx, key)
			if err != nil {
				return out, err
			}
			if !ours {
				attrs := map[string]string{"member": strconv.FormatInt(u, 10)}
				out = append(out, providers.Difference{EdgeKey: key, Kind: github.DriftTempTeamExternal,
					Observed: providers.ObservedState{Present: true, Attributes: attrs}})
			}
		}
	}
	return out, nil
}

// installationLister is the github adapter's App installation listing.
type installationLister interface {
	Installations(ctx context.Context) ([]github.Installation, error)
}

// githubInstallations turns App installations into pending org scopes for
// admin approval (GH-002) and reports an approved org whose installation id
// changed (GITHUB_INSTALLATION_CHANGED; githubCheck then refuses writes).
// It never approves anything.
func (w *Worker) githubInstallations(ctx context.Context) error {
	l, ok := w.Providers[domain.ProviderGitHub].(installationLister)
	if !ok {
		return nil
	}
	is, err := l.Installations(ctx)
	if err != nil {
		return err
	}
	return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		for _, i := range is {
			key, inst := github.OrgKey(i.OrgID), strconv.FormatInt(i.ID, 10)
			s, err := q.GitHubScopeStatus(ctx, key)
			switch {
			case noRows(err) || (err == nil && s.Status == "pending"):
				if err := q.InsertPendingGitHubScope(ctx, db.InsertPendingGitHubScopeParams{ScopeKey: key, ExternalID: &inst}); err != nil {
					return err
				}
				continue
			case err != nil:
				return err
			case s.Status != "approved" || (s.ExternalID != nil && *s.ExternalID == inst):
				continue
			}
			open, err := q.OpenDriftExists(ctx, db.OpenDriftExistsParams{Provider: string(domain.ProviderGitHub), EdgeKey: key,
				Kind: github.DriftInstallationChanged})
			if err != nil || open {
				if err != nil {
					return err
				}
				continue
			}
			if err := q.InsertDriftEvent(ctx, db.InsertDriftEventParams{Provider: string(domain.ProviderGitHub), EdgeKey: key,
				Kind: github.DriftInstallationChanged, Expected: jsonb(map[string]any{"installation_id": s.ExternalID}),
				Observed: jsonb(map[string]string{"installation_id": inst, "org_login": i.OrgLogin})}); err != nil {
				return err
			}
			w.log().Error("github installation changed; writes refused until reviewed", "scope", key)
		}
		return nil
	})
}
