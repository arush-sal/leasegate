package api

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

type meView struct {
	IdentityID       uuid.UUID        `json:"identity_id"`
	Issuer           string           `json:"issuer"`
	Subject          string           `json:"subject"`
	Email            string           `json:"email"`
	Roles            []domain.Role    `json:"roles"`
	Groups           []string         `json:"groups"`
	GroupsVerifiedAt time.Time        `json:"groups_verified_at"`
	CSRFToken        string           `json:"csrf_token"`
	IdentityMappings []mappingSummary `json:"identity_mappings"`
	// EnabledProviders are the providers this deployment serves (the request chooser shows only these);
	// CatalogAvailable is true when the catalog has entries.
	EnabledProviders []string `json:"enabled_providers"`
	CatalogAvailable bool     `json:"catalog_available"`
	Linkable         linkable `json:"linkable"`
}

// linkable says which external accounts this deployment lets a user link.
type linkable struct {
	GitHub bool `json:"github"`
	Slack  bool `json:"slack"`
}

func (s *server) githubLinkable() bool {
	return s.d.GitHubLink != nil && slices.Contains(s.d.EnabledProviders, "github")
}

type mappingSummary struct {
	Provider     string `json:"provider"`
	PrincipalKey string `json:"principal_key"`
	Status       string `json:"status"`
}

func (s *server) me(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	roles := p.Roles
	if roles == nil {
		roles = []domain.Role{}
	}
	mappings := []mappingSummary{}
	if s.d.Store != nil {
		rows, err := db.New(s.d.Store.Pool).MappingsForIdentity(r.Context(), p.IdentityID)
		if err != nil {
			return err
		}
		for _, m := range rows {
			v := viewMapping(m)
			mappings = append(mappings, mappingSummary{v.Provider, v.PrincipalKey, v.Status})
		}
	}
	writeJSON(w, http.StatusOK, meView{p.IdentityID, p.Issuer, p.Subject, p.Email, roles, nonNil(p.Groups), p.GroupsVerifiedAt,
		s.d.Sessions.CSRFToken(r.Context()), mappings, nonNil(s.d.EnabledProviders), len(s.d.Catalog) > 0,
		linkable{GitHub: s.githubLinkable(), Slack: s.d.AdminConfig.Channels.Slack}})
	return nil
}

func (s *server) version(w http.ResponseWriter, _ *http.Request, _ session.Principal) error {
	v := map[string]string{"version": s.d.Version, "commit": s.d.Commit, "ui": s.d.UIMode}
	if a, ok := s.d.Authz.(*policy.Authorizer); ok && a != nil {
		v["policy"] = a.Engine.Digest()
	}
	writeJSON(w, http.StatusOK, v)
	return nil
}

// listAudit is the role-scoped (auditor, admin) audit read, newest first,
// optionally filtered by entity (CORE-004). Chains verify with audit.VerifyChain.
func (s *server) listAudit(w http.ResponseWriter, r *http.Request, _ session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	arg := db.ListAuditPageParams{Before: before, Lim: limit}
	qs := r.URL.Query()
	if t := qs.Get("entity_type"); t != "" {
		if len(t) > 64 {
			return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "entity_type too long")
		}
		arg.EntityType = &t
	}
	if v := qs.Get("entity_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "entity_id must be a UUID")
		}
		arg.EntityID = &id
	}
	if v := qs.Get("actor_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "actor_id must be a UUID")
		}
		arg.ActorID = &id
	}
	if a := qs.Get("action"); a != "" {
		if len(a) > 128 {
			return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "action too long")
		}
		arg.Action = &a
	}
	for name, dst := range map[string]**time.Time{"since": &arg.Since, "until": &arg.Until} {
		if v := qs.Get(name); v != "" {
			at, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "%s must be an RFC 3339 time", name)
			}
			*dst = &at
		}
	}
	rows, err := db.New(s.d.Store.Pool).ListAuditPage(r.Context(), arg)
	if err != nil {
		return err
	}
	page := newPage(rows, limit, viewAudit, func(e db.AuditEvent) uuid.UUID { return e.ID })
	if err := enrichIdentityEmails(r.Context(), db.New(s.d.Store.Pool), nil, nil, page.Items); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, page)
	return nil
}

type operationView struct {
	OperationID    uuid.UUID  `json:"operation_id"`
	OperationType  string     `json:"operation_type"`
	CreatedAt      time.Time  `json:"created_at"`
	ResponseStatus *int32     `json:"response_status,omitempty"`
	RequestID      *uuid.UUID `json:"request_id,omitempty"`
	GrantID        *uuid.UUID `json:"grant_id,omitempty"`
	State          string     `json:"state"` // the entity's current state, not the state at submission
}

// getOperation reports a write's current outcome: the grant state when the
// write created or moved a grant, else the request status. Only the actor,
// an admin or an auditor may read it.
func (s *server) getOperation(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	q := db.New(s.d.Store.Pool)
	row, err := q.GetIdempotencyKeyByID(ctx, id)
	if err != nil {
		return found(err)
	}
	if row.ActorID != p.IdentityID && !p.Has(domain.RoleAdmin) && !p.Has(domain.RoleAuditor) {
		return domain.ErrNotFound
	}
	v := operationView{OperationID: row.ID, OperationType: row.OperationType, CreatedAt: row.CreatedAt, ResponseStatus: row.ResponseStatus}
	var acc accepted
	if len(row.ResponseBody) > 0 {
		if err := json.Unmarshal(row.ResponseBody, &acc); err != nil {
			return err
		}
	}
	v.RequestID, v.GrantID, v.State = acc.RequestID, acc.GrantID, acc.Status
	switch {
	case acc.GrantID != nil:
		g, err := q.GetGrant(ctx, *acc.GrantID)
		if err != nil {
			return found(err)
		}
		v.State = g.State
	case acc.RequestID != nil:
		req, err := q.GetRequest(ctx, *acc.RequestID)
		if err != nil {
			return found(err)
		}
		v.State = req.Status
		if g, err := q.GetGrantByRequest(ctx, req.ID); err == nil {
			v.GrantID, v.State = &g.ID, g.State
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	writeJSON(w, http.StatusOK, v)
	return nil
}
