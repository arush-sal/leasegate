// Package session holds the authenticated principal carried in a request
// context. W2 owns the session manager; this file is the F contract.
package session

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/policy"
)

// Principal is the server-verified identity behind a session.
type Principal struct {
	SessionID, IdentityID  uuid.UUID
	Issuer, Subject, Email string
	Roles                  []domain.Role
	Groups                 []string // "group:<email>", directory-verified
	GroupsVerifiedAt       time.Time
}

type ctxKey struct{}

// WithPrincipal returns ctx carrying p (RequireSession and tests).
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the principal, if any. No principal means unauthenticated.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// Has reports whether p holds role r.
func (p Principal) Has(r domain.Role) bool { return slices.Contains(p.Roles, r) }

// Actor is the policy view of p.
func (p Principal) Actor() policy.Actor {
	roles := make([]string, len(p.Roles))
	for i, r := range p.Roles {
		roles[i] = string(r)
	}
	return policy.Actor{GoogleSub: p.Subject, Email: strings.ToLower(p.Email), Roles: roles, Groups: p.Groups, GroupsVerifiedAt: p.GroupsVerifiedAt}
}
