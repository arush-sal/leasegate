package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"slices"
)

// Configuration writes (spec 15 Phase 2, ADR-0016): admin only, CSRF +
// Idempotency-Key, decided by the configuration policy entrypoint, and the
// change, decision record and audit event commit in one transaction. None of
// them writes to a provider or to provider tags.

func blank(s string) bool { return strings.TrimSpace(s) == "" }

func badf(format string, args ...any) error {
	return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, format, args...)
}

func conflictf(format string, args ...any) error {
	return errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, format, args...)
}

// configure authorizes c (denials are recorded on the actor's chain) and
// commits fn with the decision record and its audit event.
func (s *server) configure(ctx context.Context, w http.ResponseWriter, o op, p session.Principal, c policy.Configuration,
	fn func(ctx context.Context, q *db.Queries) (accepted, audit.Event, error)) error {
	d, err := s.d.Authz.AuthorizeConfiguration(ctx, p.Actor(), c)
	if err != nil {
		return s.denied(ctx, o, p, domain.ActorAdmin, d, err, "identity", p.IdentityID, o.typ)
	}
	return s.commit(ctx, w, o, func(ctx context.Context, _ pgx.Tx, q *db.Queries) (accepted, error) {
		rec := d.Record(&p.IdentityID, nil)
		if err := audit.RecordDecision(ctx, q, rec); err != nil {
			return accepted{}, err
		}
		acc, e, err := fn(ctx, q)
		if err != nil {
			return accepted{}, err
		}
		e.ActorID, e.ActorKind, e.Origin, e.CorrelationID, e.OccurredAt = &p.IdentityID, domain.ActorAdmin, audit.OriginWeb, o.correlation, s.d.Now()
		e.DecisionID, e.Reason = &rec.ID, c.Reason
		_, err = audit.Append(ctx, q, e)
		return acc, err
	})
}

type scopeView struct {
	ID              uuid.UUID          `json:"id"`
	Provider        string             `json:"provider"`
	ScopeKey        string             `json:"scope_key"`
	Status          string             `json:"status"`
	ProtectTagKey   *string            `json:"protect_tag_key,omitempty"`
	ProtectTagValue *string            `json:"protect_tag_value,omitempty"`
	AllowedCatalogs []string           `json:"allowed_catalogs"`
	ApprovedBy      *uuid.UUID         `json:"approved_by,omitempty"`
	ApprovedAt      *time.Time         `json:"approved_at,omitempty"`
	CreatedAt       time.Time          `json:"created_at"`
	EKS             *eks.ClusterConfig `json:"eks,omitempty"` // provider eks: the cluster allowlist
	GitHub          *github.OrgConfig  `json:"github,omitempty"`
	ExternalID      *string            `json:"external_id,omitempty"`
}

func viewScope(sc db.ApprovedProviderScope) scopeView {
	v := scopeView{sc.ID, sc.Provider, sc.ScopeKey, sc.Status, sc.ProtectTagKey, sc.ProtectTagValue, nonNil(sc.AllowedCatalogs),
		sc.ApprovedBy, sc.ApprovedAt, sc.CreatedAt, nil, nil, sc.ExternalID}
	if cfg, err := clusterConfig(sc); err == nil {
		v.EKS = &cfg
	}
	if len(sc.GithubConfig) > 0 {
		var cfg github.OrgConfig
		if json.Unmarshal(sc.GithubConfig, &cfg) == nil {
			v.GitHub = &cfg
		}
	}
	return v
}

func (s *server) listScopes(w http.ResponseWriter, r *http.Request, _ session.Principal) error {
	rows, err := db.New(s.d.Store.Pool).ListScopes(r.Context())
	if err != nil {
		return err
	}
	items := make([]scopeView, 0, len(rows))
	for _, sc := range rows {
		items = append(items, viewScope(sc))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// registerScope registers and approves an AWS account, or an EKS cluster in
// a registered account with its allowlist, with its protect tag (ADR-0012):
// resources carrying the tag are never eligible.
func (s *server) registerScope(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	var b struct {
		Provider        string             `json:"provider"`
		ScopeKey        string             `json:"scope_key"`
		ProtectTagKey   string             `json:"protect_tag_key"`
		ProtectTagValue string             `json:"protect_tag_value"`
		AllowedCatalogs []string           `json:"allowed_catalogs"`
		EKS             *eks.ClusterConfig `json:"eks"`
		GitHub          *github.OrgConfig  `json:"github"`
		InstallationID  string             `json:"installation_id"`
		Reason          string             `json:"reason"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	switch {
	case !isEKS(b.Provider) && !isGitHub(b.Provider) && b.Provider != "aws":
		return badf("only provider aws, eks and github scopes can be registered")
	case b.EKS != nil && !isEKS(b.Provider):
		return badf("eks is only for provider eks")
	case b.GitHub != nil && !isGitHub(b.Provider):
		return badf("github is only for provider github")
	case b.Provider == "aws" && !accountRe.MatchString(b.ScopeKey):
		return badf("scope_key must be a 12-digit AWS account ID")
	case blank(b.ProtectTagKey) || len(b.ProtectTagKey) > 128 || len(b.ProtectTagValue) > 256:
		return badf("protect_tag_key (1-128) and protect_tag_value (0-256) required")
	case blank(b.Reason) || len(b.Reason) > 2000:
		return badf("reason required (at most 2000 characters)")
	case len(b.AllowedCatalogs) > 100:
		return badf("too many allowed_catalogs")
	}
	var githubConfig []byte
	if isGitHub(b.Provider) {
		if _, err := github.ParseOrgKey(b.ScopeKey); err != nil {
			return badf("invalid GitHub org key")
		}
		installation, err := strconv.ParseInt(b.InstallationID, 10, 64)
		if err != nil || installation <= 0 || strconv.FormatInt(installation, 10) != b.InstallationID {
			return badf("installation_id must be a positive decimal id")
		}
		if b.GitHub == nil {
			return badf("github config required")
		}
		if err := b.GitHub.Validate(); err != nil {
			return badf("github: %v", err)
		}
		githubConfig, err = json.Marshal(b.GitHub)
		if err != nil {
			return err
		}
	}
	ctx := r.Context()
	o := newOp(r, p, "scope.register", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	target := awsiam.AccountKey(b.ScopeKey)
	if isGitHub(b.Provider) {
		target = b.ScopeKey
	}
	var eksConfig []byte
	if isEKS(b.Provider) {
		if eksConfig, err = registerEKSScope(ctx, db.New(s.d.Store.Pool), b.ScopeKey, b.EKS); err != nil {
			return err
		}
		target = b.ScopeKey // the cluster key
	}
	c := policy.Configuration{Action: policy.ActionScopeRegister, Provider: b.Provider, TargetKey: target,
		Setting: "approved", Reason: b.Reason}
	return s.configure(ctx, w, o, p, c, func(ctx context.Context, q *db.Queries) (accepted, audit.Event, error) {
		now := s.d.Now()
		var sc db.ApprovedProviderScope
		var err error
		if isGitHub(b.Provider) {
			sc, err = q.ApproveGitHubScope(ctx, db.ApproveGitHubScopeParams{ScopeKey: b.ScopeKey, InstallationID: &b.InstallationID, ApprovedBy: &p.IdentityID, ApprovedAt: &now, GithubConfig: githubConfig, ProtectTagKey: &b.ProtectTagKey, ProtectTagValue: &b.ProtectTagValue, AllowedCatalogs: nonNil(b.AllowedCatalogs)})
			if errors.Is(err, pgx.ErrNoRows) {
				return accepted{}, audit.Event{}, outOfScope("org was not discovered pending with this installation id")
			}
		} else {
			sc, err = q.InsertApprovedScope(ctx, db.InsertApprovedScopeParams{Provider: b.Provider, ScopeKey: b.ScopeKey,
				ApprovedBy: &p.IdentityID, ApprovedAt: &now, AllowedCatalogs: nonNil(b.AllowedCatalogs),
				ProtectTagKey: &b.ProtectTagKey, ProtectTagValue: &b.ProtectTagValue, EksConfig: eksConfig})
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return accepted{}, audit.Event{}, conflictf("the scope is already registered")
		} else if err != nil {
			return accepted{}, audit.Event{}, err
		}
		e := audit.Event{EntityType: "scope", EntityID: sc.ID, Action: "scope.registered", After: viewScope(sc)}
		return accepted{Status: sc.Status, EntityID: &sc.ID}, e, nil
	})
}

type selectionView struct {
	Selection      *string `json:"admin_selection"`
	Reason         *string `json:"selection_reason"`
	EvidenceDigest string  `json:"evidence_digest"`
	TagProtected   bool    `json:"tag_protected"`
}

// selectResource records MANAGEABLE or EXCLUDED on a discovered resource
// (not an edge) for the exact evidence the admin reviewed. It never writes
// tags; a tag-protected resource stays protected whatever is selected.
func (s *server) selectResource(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b struct {
		Selection      string `json:"selection"`
		Reason         string `json:"reason"`
		EvidenceDigest string `json:"evidence_digest"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	switch {
	case b.Selection != "MANAGEABLE" && b.Selection != "EXCLUDED":
		return badf("selection must be MANAGEABLE or EXCLUDED")
	case blank(b.Reason) || len(b.Reason) > 2000:
		return badf("reason required (at most 2000 characters)")
	case b.EvidenceDigest == "":
		return badf("evidence_digest required")
	}
	ctx := r.Context()
	o := newOp(r, p, "resource.select", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	res, err := db.New(s.d.Store.Pool).GetResource(ctx, id)
	if err != nil {
		return found(err)
	}
	if res.Kind != "resource" {
		return badf("only resources are selectable; an edge inherits its parents' class")
	}
	c := policy.Configuration{Action: policy.ActionResourceSelect, Provider: res.Provider, TargetKey: res.Key, Setting: b.Selection, Reason: b.Reason}
	return s.configure(ctx, w, o, p, c, func(ctx context.Context, q *db.Queries) (accepted, audit.Event, error) {
		cur, err := q.ProtectedResourceForUpdate(ctx, res.ID)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return accepted{}, audit.Event{}, conflictf("the resource has no discovery observation yet")
		case err != nil:
			return accepted{}, audit.Event{}, err
		case cur.EvidenceDigest != b.EvidenceDigest:
			return accepted{}, audit.Event{}, conflictf("the evidence changed since it was reviewed; reload and review again")
		}
		now := s.d.Now()
		upd, err := q.SetAdminSelection(ctx, db.SetAdminSelectionParams{Key: res.Key, Selection: &b.Selection, SelectedBy: &p.IdentityID,
			SelectionReason: &b.Reason, SelectedAt: &now})
		if err != nil {
			return accepted{}, audit.Event{}, err
		}
		e := audit.Event{EntityType: "resource", EntityID: res.ID, Action: "resource.selected",
			Before: selectionView{cur.AdminSelection, cur.SelectionReason, cur.EvidenceDigest, cur.TagProtected},
			After:  selectionView{upd.AdminSelection, upd.SelectionReason, upd.EvidenceDigest, upd.TagProtected}}
		return accepted{Status: b.Selection, EntityID: &res.ID}, e, nil
	})
}

type identityView struct {
	ID      uuid.UUID `json:"id"`
	Issuer  string    `json:"issuer"`
	Subject string    `json:"subject"`
	Email   string    `json:"email"`
	Status  string    `json:"status"`
}

func (s *server) listIdentities(w http.ResponseWriter, r *http.Request, _ session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	arg := db.ListIdentitiesParams{Before: before, Lim: limit}
	if e := r.URL.Query().Get("email"); e != "" {
		if len(e) > 320 {
			return badf("email too long")
		}
		arg.Email = &e
	}
	rows, err := db.New(s.d.Store.Pool).ListIdentities(r.Context(), arg)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, newPage(rows, limit, func(i db.Identity) identityView {
		return identityView{i.ID, i.Issuer, i.Subject, i.Email, i.Status}
	}, func(i db.Identity) uuid.UUID { return i.ID }))
	return nil
}

type mappingView struct {
	ID                 uuid.UUID  `json:"id"`
	IdentityID         uuid.UUID  `json:"identity_id"`
	Provider           string     `json:"provider"`
	PrincipalKey       string     `json:"principal_key"`
	PrincipalID        string     `json:"principal_id"`
	Status             string     `json:"status"`
	VerificationMethod string     `json:"verification_method"`
	ReviewerID         *uuid.UUID `json:"reviewer_id,omitempty"`
	ProofAt            *time.Time `json:"proof_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

func viewMapping(m db.IdentityMapping) mappingView {
	key := ""
	if m.ProviderPrincipalName != nil {
		key = *m.ProviderPrincipalName
	}
	return mappingView{m.ID, m.IdentityID, m.Provider, key, m.ProviderPrincipalID, m.Status, m.VerificationMethod, m.ReviewerID,
		m.ProofAt, m.CreatedAt}
}

func (s *server) listMappings(w http.ResponseWriter, r *http.Request, _ session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	arg := db.ListMappingsParams{Before: before, Lim: limit}
	if pr := r.URL.Query().Get("provider"); pr != "" {
		arg.Provider = &pr
	}
	rows, err := db.New(s.d.Store.Pool).ListMappings(r.Context(), arg)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, newPage(rows, limit, viewMapping, func(m db.IdentityMapping) uuid.UUID { return m.ID }))
	return nil
}

// verificationAdminReview marks an admin-reviewed mapping to a discovered principal.
const verificationAdminReview = "admin_review"

// createMapping maps an identity to a discovered IAM user in an approved
// account (ID-003). The principal ID is the discovered unique ID, never the
// caller's; an identity or principal that already has an active mapping is
// ambiguous (409).
func (s *server) createMapping(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	var b struct {
		IdentityID   uuid.UUID `json:"identity_id"`
		Provider     string    `json:"provider"`
		PrincipalKey string    `json:"principal_key"`
		Reason       string    `json:"reason"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	acct, t, _, kerr := awsiam.ParseResourceKey(b.PrincipalKey)
	switch {
	case !slices.Contains(domain.MappingProviders, domain.ProviderKind(b.Provider)):
		return badf("unknown mapping provider")
	case b.Provider != "aws" && b.Provider != "slack" && b.Provider != "jira":
		return badf("provider requires its verified linking flow")
	case b.Provider == "slack" && !channels.ValidSlackID(b.PrincipalKey):
		return badf("principal_key must be a Slack team:user id")
	case b.Provider == "jira" && (blank(b.PrincipalKey) || len(b.PrincipalKey) > 200 || strings.ContainsAny(b.PrincipalKey, " \t\r\n")):
		return badf("principal_key must be a Jira accountId")
	case b.Provider == "aws" && (kerr != nil || t != awsiam.TypeUser):
		return badf("principal_key must be an IAM user key")
	case blank(b.Reason) || len(b.Reason) > 2000:
		return badf("reason required (at most 2000 characters)")
	}
	ctx := r.Context()
	o := newOp(r, p, "identity_mapping.create", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	q := db.New(s.d.Store.Pool)
	if ident, err := q.GetIdentity(ctx, b.IdentityID); errors.Is(err, pgx.ErrNoRows) || (err == nil && ident.Status != "active") {
		return badf("unknown or disabled identity")
	} else if err != nil {
		return err
	}
	principalID := b.PrincipalKey
	if b.Provider == "aws" {
		if _, err := q.ApprovedScope(ctx, db.ApprovedScopeParams{Provider: "aws", ScopeKey: acct}); errors.Is(err, pgx.ErrNoRows) {
			return outOfScope("AWS account is not an approved scope")
		} else if err != nil {
			return err
		}
		res, ids, _, lookupErr := resourceByKey(ctx, q, b.PrincipalKey)
		if lookupErr != nil {
			return lookupErr
		}
		if res == nil || res.Kind != "resource" || blank(ids[awsiam.IDUniqueID]) {
			return badf("the IAM user has not been discovered")
		}
		principalID = ids[awsiam.IDUniqueID]
	}
	c := policy.Configuration{Action: policy.ActionIdentityMap, Provider: b.Provider, TargetKey: b.PrincipalKey, Setting: "active", Reason: b.Reason}
	return s.configure(ctx, w, o, p, c, func(ctx context.Context, q *db.Queries) (accepted, audit.Event, error) {
		now := s.d.Now()
		m, err := q.InsertActiveMapping(ctx, db.InsertActiveMappingParams{IdentityID: b.IdentityID, Provider: b.Provider,
			PrincipalID: principalID, PrincipalName: &b.PrincipalKey, VerificationMethod: verificationAdminReview,
			ReviewerID: &p.IdentityID, ProofAt: &now})
		if errors.Is(err, pgx.ErrNoRows) {
			return accepted{}, audit.Event{}, conflictf("the identity or principal already has an active mapping (ambiguous)")
		} else if err != nil {
			return accepted{}, audit.Event{}, err
		}
		e := audit.Event{EntityType: "identity_mapping", EntityID: m.ID, Action: "identity_mapping.created", After: viewMapping(m)}
		return accepted{Status: m.Status, EntityID: &m.ID}, e, nil
	})
}

// revokeMapping ends an active mapping; new requests and approvals for it are refused.
func (s *server) revokeMapping(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b struct {
		Reason string `json:"reason"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	if blank(b.Reason) || len(b.Reason) > 2000 {
		return badf("reason required (at most 2000 characters)")
	}
	ctx := r.Context()
	o := newOp(r, p, "identity_mapping.revoke", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	m, err := db.New(s.d.Store.Pool).GetMapping(ctx, id)
	if err != nil {
		return found(err)
	}
	if m.Status != "active" {
		return conflictf("the mapping is not active")
	}
	key := viewMapping(m).PrincipalKey
	if key == "" {
		key = m.ProviderPrincipalID
	}
	c := policy.Configuration{Action: policy.ActionIdentityUnmap, Provider: m.Provider, TargetKey: key, Setting: "revoked", Reason: b.Reason}
	return s.configure(ctx, w, o, p, c, func(ctx context.Context, q *db.Queries) (accepted, audit.Event, error) {
		upd, err := q.RevokeMapping(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return accepted{}, audit.Event{}, conflictf("the mapping is not active")
		} else if err != nil {
			return accepted{}, audit.Event{}, err
		}
		e := audit.Event{EntityType: "identity_mapping", EntityID: id, Action: "identity_mapping.revoked",
			Before: viewMapping(m), After: viewMapping(upd)}
		return accepted{Status: upd.Status, EntityID: &id}, e, nil
	})
}
