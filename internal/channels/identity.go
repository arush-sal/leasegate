package channels

import (
	"context"
	"errors"
	"github.com/arush-sal/leasegate/internal/auth/oidc"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/jackc/pgx/v5"
)

// IdentityQueries is part of the channels package API.
type IdentityQueries interface {
	ChannelIdentity(context.Context, db.ChannelIdentityParams) (db.Identity, error)
}
type identityResolver struct {
	q   IdentityQueries
	cfg authpolicy.Config
	gv  authpolicy.GroupVerifier
}

// NewIdentities re-evaluates stored, verified identity data against a fresh
// directory cache for each channel call. Payload names and emails are unused.
func NewIdentities(q IdentityQueries, c config.Config, gv authpolicy.GroupVerifier) Identities {
	a := c.Auth
	return &identityResolver{q: q, gv: gv, cfg: authpolicy.Config{AllowedDomains: a.AllowedDomains, AllowedConnectors: a.AllowedConnectors,
		AllowedUsers: a.AllowedUsers, AllowedGroups: a.AllowedGroups, AllowAnyDomainUser: a.AllowAnyDomainUser, RequesterDomains: a.RequesterDomains, GoogleDirect: c.OIDC.Mode == config.OIDCModeGoogle, RequireHD: c.OIDC.RequireHostedDomain,
		AdminUsers: a.AdminUsers, AdminGroups: a.AdminGroups, ApproverUsers: a.ApproverUsers, ApproverGroups: a.ApproverGroups,
		AuditorUsers: a.AuditorUsers, AuditorGroups: a.AuditorGroups, SelfApproveUsers: a.SelfApproveUsers}}
}
func (i *identityResolver) Resolve(ctx context.Context, c Channel, external string) (session.Principal, error) {
	if c != Slack && c != Jira {
		return session.Principal{}, ErrUnlinked
	}
	id, err := i.q.ChannelIdentity(ctx, db.ChannelIdentityParams{Provider: string(c), ProviderPrincipalID: external})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && id.Status != "active" {
		return session.Principal{}, ErrUnlinked
	}
	if err != nil {
		return session.Principal{}, err
	}
	ident := &oidc.Identity{Subject: id.Subject, Email: id.Email, Connector: id.ConnectorID}
	if id.VerifiedDomain != nil {
		ident.HostedDomain = *id.VerifiedDomain
	}
	if id.UpstreamSubject != nil {
		ident.UpstreamSubject = *id.UpstreamSubject
	}
	d := authpolicy.New(i.cfg, i.gv).Evaluate(ctx, ident)
	if !d.Allowed {
		return session.Principal{}, ErrUnlinked
	}
	return session.Principal{IdentityID: id.ID, Issuer: id.Issuer, Subject: id.Subject, Email: id.Email, Roles: session.RolesFor(d), Groups: d.Groups, GroupsVerifiedAt: d.VerifiedAt}, nil
}
