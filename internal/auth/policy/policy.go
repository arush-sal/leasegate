// Package policy holds LeaseGate's independent Go allow-checks for logins.
//
// These run after oidc verification and never trust a "groups" claim:
// oidc.Identity has no groups field, and Google ID tokens have none anyway.
// Group membership comes only from an injected GroupVerifier.
//
// Production GroupVerifier (not implemented in Phase 0): Google Admin SDK
// Directory API members.hasMember(groupKey, memberKey), scope
// https://www.googleapis.com/auth/admin.directory.group.member.readonly,
// via a service account with domain-wide delegation impersonating an admin
// user that has read access to groups. hasMember resolves nesting only within
// one domain; cross-domain nesting returns an error (treated as a failure here).
//
// Failure rules (fail closed):
//   - Admin/Approver by group: only a lookup that succeeded within CacheTTL
//     counts. Errors or stale entries deny the privilege (never served stale).
//   - Admin/Approver by email allowlist needs no lookup and survives outages.
//   - Basic requester login by group: a lookup error may fall back to the last
//     successful answer if it is younger than StaleGrace (so a directory outage
//     does not lock out every user); otherwise deny. Requester login by email
//     allowlist needs no lookup.
package policy

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/arush-sal/leasegate/internal/auth/oidc"
)

// GroupVerifier reports whether email is a (possibly nested) member of group.
type GroupVerifier interface {
	IsMember(ctx context.Context, group, email string) (bool, error)
}

// Config holds the allow-lists and cache settings for Policy.
type Config struct {
	AllowedDomains []string // required: email domain (and hd, if present) must match
	RequireHD      bool     // deny when the issuer did not forward a Google hd claim
	AllowedUsers   []string // requester login by email
	AllowedGroups  []string // requester login by verified group
	AdminUsers     []string
	AdminGroups    []string
	ApproverUsers  []string
	ApproverGroups []string
	CacheTTL       time.Duration // default 60s
	StaleGrace     time.Duration // requester-only stale fallback; default 0 = none
	Now            func() time.Time
}

// Decision is the outcome of evaluating an identity against the policy.
type Decision struct {
	Allowed  bool
	Admin    bool
	Approver bool
	Reason   string // for audit logs; not for end users
}

// Policy decides whether an authenticated identity may log in and with which roles.
type Policy struct {
	cfg Config
	gv  GroupVerifier
	mu  sync.Mutex
	c   map[string]entry
}

type entry struct {
	member bool
	at     time.Time
}

// New returns a Policy, defaulting CacheTTL to one minute and Now to time.Now.
func New(cfg Config, gv GroupVerifier) *Policy {
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Policy{cfg: cfg, gv: gv, c: map[string]entry{}}
}

// Evaluate applies the domain, hosted-domain and user/group rules to id.
func (p *Policy) Evaluate(ctx context.Context, id *oidc.Identity) Decision {
	email := strings.ToLower(strings.TrimSpace(id.Email))
	at := strings.LastIndexByte(email, '@')
	if at < 1 || strings.Count(email, "@") != 1 {
		return Decision{Reason: "malformed email"}
	}
	if !contains(p.cfg.AllowedDomains, email[at+1:]) {
		return Decision{Reason: "email domain not allowed"}
	}
	if hd := strings.ToLower(id.HostedDomain); hd != "" {
		if !contains(p.cfg.AllowedDomains, hd) {
			return Decision{Reason: "hosted domain not allowed"}
		}
	} else if p.cfg.RequireHD {
		return Decision{Reason: "hosted domain claim required but absent"}
	}

	d := Decision{}
	d.Admin = contains(p.cfg.AdminUsers, email) || p.anyGroup(ctx, p.cfg.AdminGroups, email, false)
	d.Approver = contains(p.cfg.ApproverUsers, email) || p.anyGroup(ctx, p.cfg.ApproverGroups, email, false)
	switch {
	case d.Admin || d.Approver:
		d.Allowed, d.Reason = true, "privileged role"
	case len(p.cfg.AllowedUsers) == 0 && len(p.cfg.AllowedGroups) == 0:
		d.Allowed, d.Reason = true, "domain-only mode"
	case contains(p.cfg.AllowedUsers, email):
		d.Allowed, d.Reason = true, "user allowlist"
	case p.anyGroup(ctx, p.cfg.AllowedGroups, email, true):
		d.Allowed, d.Reason = true, "requester group"
	default:
		d.Reason = "not allowlisted and not in an allowed group"
	}
	return d
}

func (p *Policy) anyGroup(ctx context.Context, groups []string, email string, staleOK bool) bool {
	for _, g := range groups {
		if p.isMember(ctx, strings.ToLower(g), email, staleOK) {
			return true
		}
	}
	return false
}

func (p *Policy) isMember(ctx context.Context, group, email string, staleOK bool) bool {
	key := group + "|" + email
	now := p.cfg.Now()
	p.mu.Lock()
	e, ok := p.c[key]
	p.mu.Unlock()
	if ok && now.Sub(e.at) <= p.cfg.CacheTTL {
		return e.member
	}
	m, err := p.gv.IsMember(ctx, group, email)
	if err != nil {
		// fail closed; stale answer only for basic login, within grace
		return staleOK && ok && now.Sub(e.at) <= p.cfg.StaleGrace && e.member
	}
	p.mu.Lock()
	p.c[key] = entry{m, now} // ponytail: unbounded map, add eviction when user count is large
	p.mu.Unlock()
	return m
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), v) {
			return true
		}
	}
	return false
}
