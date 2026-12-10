package scopes

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Registration in the API is a single step: a registered scope is approved
// at once (approved_by = the admin). The file mirrors that: a listed scope is
// approved by the system identity below, so the file itself is the approval
// (it is operator-controlled deployment config).
const (
	sysIssuer  = "leasegate:system"
	sysSubject = "scopes-file"
)

// Result counts what Apply did.
type Result struct {
	Created, Updated, Unchanged int
	// Skipped lists github scopes whose org is not discovered yet; they are applied by the
	// first run after discovery.
	Skipped []string
	// SelectionsApplied counts root_selection values written; SelectionsPending lists root resources not
	// discovered yet (no observation to select): a later run applies them.
	SelectionsApplied int
	SelectionsPending []string
	// SelectionConflicts lists roots where an admin EXCLUDED selection blocks the file's manageable: the admin's
	// choice is kept (config may tighten, never loosen).
	SelectionConflicts []string
}

// ApplyFile reads nothing; it applies parsed specs in one transaction: aws
// first, then github, then eks (an eks cluster needs its account approved).
// Existing approved scopes are updated in place only when something differs;
// nothing is ever deleted. Each write appends one audit event (actor kind
// system, origin config) carrying the file's sha256.
func ApplyFile(ctx context.Context, pool *pgxpool.Pool, specs []Spec, sum string, now time.Time) (Result, error) {
	var res Result
	tx, err := pool.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	order := map[string]int{"aws": 0, "github": 1, "eks": 2}
	sorted := slices.SortedStableFunc(slices.Values(specs), func(a, b Spec) int { return order[a.Provider] - order[b.Provider] })
	a := applier{q: q, sum: sum, now: now}
	for _, s := range sorted {
		w, err := a.apply(ctx, s)
		if err != nil {
			return Result{}, fmt.Errorf("scope %s %s: %w", s.Provider, s.ScopeKey, err)
		}
		switch w {
		case "skipped":
			res.Skipped = append(res.Skipped, s.ScopeKey)
		case "created":
			res.Created++
		case "updated":
			res.Updated++
		default:
			res.Unchanged++
		}
	}
	// Root selections come last: they need nothing the scope writes above, and never block a scope.
	for _, s := range sorted {
		if s.RootSelection == "" {
			continue
		}
		wrote, err := a.selectRoot(ctx, s)
		switch {
		case errors.Is(err, errNotDiscovered):
			res.SelectionsPending = append(res.SelectionsPending, s.RootKey())
		case errors.Is(err, errConflict):
			res.SelectionConflicts = append(res.SelectionConflicts, s.RootKey())
		case err != nil:
			return Result{}, fmt.Errorf("scope %s %s: root_selection: %w", s.Provider, s.ScopeKey, err)
		case wrote:
			res.SelectionsApplied++
		}
	}
	return res, tx.Commit(ctx)
}

var (
	errNotDiscovered = errors.New("root resource not discovered yet")
	errConflict      = errors.New("admin EXCLUDED selection kept over the file's manageable")
)

type selectionAudit struct {
	Selection      *string `json:"admin_selection"`
	Reason         *string `json:"selection_reason"`
	EvidenceDigest string  `json:"evidence_digest"`
	TagProtected   bool    `json:"tag_protected"`
}

// selectRoot applies the admin ownership selection to the scope's root resource exactly as the admin API
// does (SetAdminSelection, audited as resource.selected), but with the system identity and origin config.
// It reports false when the stored selection already equals the file's.
//
// Config may tighten, never loosen: "excluded" is applied even over an admin selection (audited as an override);
// "manageable" is applied only when there is no selection or the current one came from config (selected_by is the
// system identity). Over an admin EXCLUDED it is kept (errConflict) and one conflict audit is written per file sha.
func (a *applier) selectRoot(ctx context.Context, s Spec) (bool, error) {
	key, want := s.RootKey(), s.SelectionValue()
	cur, err := a.q.ProtectedStateForUpdate(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, errNotDiscovered
	} else if err != nil {
		return false, err
	}
	if cur.AdminSelection != nil && *cur.AdminSelection == want {
		return false, nil
	}
	sysID, err := a.system(ctx)
	if err != nil {
		return false, err
	}
	fromAdmin := cur.AdminSelection != nil && (cur.SelectedBy == nil || *cur.SelectedBy != sysID)
	if fromAdmin && want == "MANAGEABLE" && *cur.AdminSelection == "EXCLUDED" {
		return false, a.conflict(ctx, cur)
	}
	override := ""
	if fromAdmin && want == "EXCLUDED" {
		override = "; overrode an admin selection (" + *cur.AdminSelection + ")"
	}
	reason := "scopes file root_selection (sha256:" + a.sum + ")"
	upd, err := a.q.SetAdminSelection(ctx, db.SetAdminSelectionParams{Key: key, Selection: &want, SelectedBy: &sysID,
		SelectionReason: &reason, SelectedAt: &a.now})
	if err != nil {
		return false, err
	}
	e := audit.Event{EntityType: "resource", EntityID: cur.ResourceID, Action: "resource.selected", ActorID: &sysID, ActorKind: domain.ActorSystem,
		Origin: audit.OriginConfig, OccurredAt: a.now, Reason: "declarative scopes file sha256:" + a.sum + override,
		Before: selectionAudit{cur.AdminSelection, cur.SelectionReason, cur.EvidenceDigest, cur.TagProtected},
		After:  selectionAudit{upd.AdminSelection, upd.SelectionReason, upd.EvidenceDigest, upd.TagProtected}}
	_, err = audit.Append(ctx, a.q, e)
	return err == nil, err
}

// conflict records (once per file sha) that the file's manageable was not applied over an admin EXCLUDED, and
// returns errConflict.
func (a *applier) conflict(ctx context.Context, cur db.ProtectedStateForUpdateRow) error {
	reason := "scopes file sha256:" + a.sum + " root_selection manageable not applied: admin EXCLUDED selection kept"
	done, err := a.q.SelectionConflictAudited(ctx, db.SelectionConflictAuditedParams{EntityID: cur.ResourceID, Reason: reason})
	if err != nil {
		return err
	}
	if !done {
		sysID, err := a.system(ctx)
		if err != nil {
			return err
		}
		e := audit.Event{EntityType: "resource", EntityID: cur.ResourceID, Action: "resource.selection_conflict", ActorID: &sysID,
			ActorKind: domain.ActorSystem, Origin: audit.OriginConfig, OccurredAt: a.now, Reason: reason,
			Before: selectionAudit{cur.AdminSelection, cur.SelectionReason, cur.EvidenceDigest, cur.TagProtected}}
		if _, err := audit.Append(ctx, a.q, e); err != nil {
			return err
		}
	}
	return errConflict
}

type applier struct {
	q   *db.Queries
	sum string
	now time.Time
	sys *uuid.UUID
}

func (a *applier) system(ctx context.Context) (uuid.UUID, error) {
	if a.sys == nil {
		id, err := a.q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: sysIssuer, Subject: sysSubject, ConnectorID: "system", Email: "scopes-file@leasegate.invalid"})
		if err != nil {
			return uuid.Nil, err
		}
		a.sys = &id.ID
	}
	return *a.sys, nil
}

type fileView struct {
	Provider          string             `json:"provider"`
	ScopeKey          string             `json:"scope_key"`
	Status            string             `json:"status"`
	ProtectTagKey     *string            `json:"protect_tag_key"`
	ProtectTagValue   *string            `json:"protect_tag_value"`
	AllowedCatalogs   []string           `json:"allowed_catalogs"`
	ProtectedByDesign bool               `json:"protected_by_design"`
	EKS               *eks.ClusterConfig `json:"eks,omitempty"`
	GitHub            *github.OrgConfig  `json:"github,omitempty"`
	FileSHA256        string             `json:"file_sha256,omitempty"`
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func view(sc db.ApprovedProviderScope, sum string) fileView {
	v := fileView{Provider: sc.Provider, ScopeKey: sc.ScopeKey, Status: sc.Status, ProtectTagKey: sc.ProtectTagKey,
		ProtectTagValue: sc.ProtectTagValue, AllowedCatalogs: nonNil(sc.AllowedCatalogs), ProtectedByDesign: sc.ProtectedByDesign, FileSHA256: sum}
	if len(sc.EksConfig) > 0 {
		var c eks.ClusterConfig
		if json.Unmarshal(sc.EksConfig, &c) == nil {
			c.AllowedPolicyARNs, c.AllowedNamespaces = nonNil(c.AllowedPolicyARNs), nonNil(c.AllowedNamespaces)
			v.EKS = &c
		}
	}
	if len(sc.GithubConfig) > 0 {
		var c github.OrgConfig
		if json.Unmarshal(sc.GithubConfig, &c) == nil {
			v.GitHub = &c
		}
	}
	return v
}

// same compares what the file controls, ignoring status and the sha.
func same(a, b fileView) bool {
	a.FileSHA256, b.FileSHA256 = "", ""
	x, _ := json.Marshal(a, json.Deterministic(true))
	y, _ := json.Marshal(b, json.Deterministic(true))
	return string(x) == string(y)
}

func (a *applier) apply(ctx context.Context, s Spec) (string, error) {
	var eksConfig, githubConfig []byte
	var err error
	if s.EKS != nil {
		if eksConfig, err = json.Marshal(s.EKS); err != nil {
			return "", err
		}
	}
	if s.GitHub != nil {
		if githubConfig, err = json.Marshal(s.GitHub); err != nil {
			return "", err
		}
	}
	if s.Provider == "eks" {
		acct, _, _, _ := eks.ParseClusterKey(s.ScopeKey)
		if _, err := a.q.ApprovedScope(ctx, db.ApprovedScopeParams{Provider: "aws", ScopeKey: acct}); errors.Is(err, pgx.ErrNoRows) {
			return "", errors.New("the cluster's AWS account is not an approved scope (list it in the file or register it first)")
		} else if err != nil {
			return "", err
		}
	}
	cur, err := a.q.ScopeByKeyForUpdate(ctx, db.ScopeByKeyForUpdateParams{Provider: s.Provider, ScopeKey: s.ScopeKey})
	missing := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !missing {
		return "", err
	}
	switch {
	case missing && s.Provider == "github":
		return "skipped", nil // not discovered yet: applied by the next run after discovery
	case !missing && cur.Status != "approved" && s.Provider != "github":
		return "", fmt.Errorf("the scope exists with status %q; resolve it with the admin API", cur.Status)
	case !missing && cur.Status == "revoked":
		return "", errors.New("the scope is revoked; resolve it with the admin API")
	case !missing && s.Provider == "github" && (cur.ExternalID == nil || *cur.ExternalID != s.InstallationID):
		return "", errors.New("installation_id does not match the discovered installation")
	}
	sysID, sysErr := uuid.Nil, error(nil)
	write := func() (db.ApprovedProviderScope, string, error) {
		if sysID, sysErr = a.system(ctx); sysErr != nil {
			return db.ApprovedProviderScope{}, "", sysErr
		}
		tk, tv := s.ProtectTagKey, s.ProtectTagValue
		switch {
		case missing:
			sc, err := a.q.InsertApprovedScope(ctx, db.InsertApprovedScopeParams{Provider: s.Provider, ScopeKey: s.ScopeKey,
				ApprovedBy: &sysID, ApprovedAt: &a.now, AllowedCatalogs: nonNil(s.AllowedCatalogs),
				ProtectTagKey: &tk, ProtectTagValue: &tv, EksConfig: eksConfig, ProtectedByDesign: s.ProtectedByDesign})
			return sc, "scope.registered", err
		case cur.Status == "pending": // github
			sc, err := a.q.ApproveGitHubScope(ctx, db.ApproveGitHubScopeParams{ScopeKey: s.ScopeKey, InstallationID: &s.InstallationID,
				ApprovedBy: &sysID, ApprovedAt: &a.now, GithubConfig: githubConfig, ProtectTagKey: &tk, ProtectTagValue: &tv,
				AllowedCatalogs: nonNil(s.AllowedCatalogs), ProtectedByDesign: s.ProtectedByDesign})
			return sc, "scope.registered", err
		default:
			sc, err := a.q.UpdateApprovedScopeFromFile(ctx, db.UpdateApprovedScopeFromFileParams{ID: cur.ID, ProtectTagKey: &tk,
				ProtectTagValue: &tv, AllowedCatalogs: nonNil(s.AllowedCatalogs), EksConfig: eksConfig, GithubConfig: githubConfig, ProtectedByDesign: s.ProtectedByDesign})
			return sc, "scope.updated_from_file", err
		}
	}
	want := fileView{Provider: s.Provider, ScopeKey: s.ScopeKey, Status: "approved", ProtectTagKey: &s.ProtectTagKey,
		ProtectTagValue: &s.ProtectTagValue, AllowedCatalogs: nonNil(s.AllowedCatalogs), ProtectedByDesign: s.ProtectedByDesign, EKS: s.EKS, GitHub: s.GitHub}
	if s.EKS != nil {
		c := *s.EKS
		c.AllowedPolicyARNs, c.AllowedNamespaces = nonNil(c.AllowedPolicyARNs), nonNil(c.AllowedNamespaces)
		want.EKS = &c
	}
	if !missing && cur.Status == "approved" && same(view(cur, ""), want) {
		return "unchanged", nil
	}
	sc, action, err := write()
	if err != nil {
		return "", err
	}
	if !missing && (deref(cur.ProtectTagKey) != s.ProtectTagKey || deref(cur.ProtectTagValue) != s.ProtectTagValue) {
		// Evidence computed with the old selector must not keep a resource eligible: fail closed until rediscovery.
		if _, err := a.q.StaleScopeEvidence(ctx, db.StaleScopeEvidenceParams{Provider: s.Provider, ScopeKey: s.ScopeKey}); err != nil {
			return "", err
		}
	}
	e := audit.Event{EntityType: "scope", EntityID: sc.ID, Action: action, ActorID: &sysID, ActorKind: domain.ActorSystem,
		Origin: audit.OriginConfig, After: view(sc, a.sum), OccurredAt: a.now, Reason: "declarative scopes file sha256:" + a.sum}
	if !missing {
		e.Before = view(cur, "")
	}
	if _, err := audit.Append(ctx, a.q, e); err != nil {
		return "", err
	}
	if missing || cur.Status == "pending" {
		return "created", nil
	}
	return "updated", nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
