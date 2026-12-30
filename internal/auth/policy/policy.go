// Package policy holds LeaseGate's independent Go allow-checks for logins.
//
// These run after oidc verification and never trust a "groups" claim:
// oidc.Identity has no groups field, and Google ID tokens have none anyway.
// Group membership comes only from an injected GroupVerifier.
//
// Production GroupVerifier (internal/auth/googledir): Google Admin SDK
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
//     allowlist needs no lookup. Requester groups are checked for privileged
//     users too, so a group admin keeps basic login during an outage.
//   - Connector pin: the Dex connector (federated_claims.connector_id) must be
//     in AllowedConnectors. Dex's google connector is the only place Google's
//     hd is checked, so a login through any other connector is denied.
//   - Google direct mode (GoogleDirect): no connector pin. Hosted-domain
//     rules (RequireHD) are a separate toggle; see Config.RequireHD.
//   - Empty AllowedUsers and AllowedGroups deny all requester login unless
//     AllowAnyDomainUser is explicitly true (ID-001).
//   - Emails and hd must be printable ASCII; only ASCII is case-folded, so
//     Unicode look-alikes (U+212A Kelvin, U+017F long s) never match.
package policy

import (
	"context"
	"slices"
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
	// RequireHD (LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN; default on in google
	// mode) makes the signed hd claim the only domain proof: a token with hd
	// must have hd (and the email domain) in AllowedDomains; a token without hd
	// is admitted only for an exact AllowedUsers email whose domain is NOT in
	// AllowedDomains (an allowed domain without hd means an unmanaged account
	// using a company address). Group and domain-only rules never admit a token
	// without hd. Off: the email domain must be allowed, and hd if present.
	RequireHD bool
	// AllowedConnectors is required in dex mode: Dex connector ids (exact match) whose
	// logins are accepted, e.g. ["google"]. Empty denies every login.
	AllowedConnectors []string
	// GoogleDirect is LEASEGATE_OIDC_MODE=google: tokens come straight from
	// Google, so there is no connector to pin and AllowedConnectors is ignored.
	GoogleDirect bool
	// AllowAnyDomainUser, when true and AllowedUsers and AllowedGroups are both
	// empty, lets any verified account in AllowedDomains log in as requester.
	// Default false: empty allowlists deny all (fail closed, ID-001).
	AllowAnyDomainUser bool
	// RequesterDomains (a subset of AllowedDomains) lets any account whose
	// signed hd claim is listed log in as requester, in addition to the exact
	// user and group allowlists. Never matched on the email suffix: a token
	// without hd never qualifies. Empty: no domain-wide requester login.
	RequesterDomains []string
	AllowedUsers     []string // requester login by email
	AllowedGroups    []string // requester login by verified group
	AdminUsers       []string
	AdminGroups      []string
	ApproverUsers    []string
	ApproverGroups   []string
	AuditorUsers     []string
	AuditorGroups    []string
	SelfApproveUsers []string      // self_approver by email only; never grants login by itself
	CacheTTL         time.Duration // default 60s
	StaleGrace       time.Duration // requester-only stale fallback; default 0 = none
	Now              func() time.Time
}

// Decision is the outcome of evaluating an identity against the policy.
type Decision struct {
	Allowed bool
	// Requester is set only by the requester allowlist, a requester group or
	// AllowAnyDomainUser; privileged roles alone log in without it.
	Requester bool
	Admin     bool
	Approver  bool
	Auditor   bool
	// SelfApprover lets the user approve own requests (policy still applies).
	SelfApprover bool
	// Groups are the configured groups ("group:<email>") the directory
	// positively confirmed for this user; never taken from a token.
	Groups []string
	// VerifiedAt is when the oldest directory answer behind this decision was
	// looked up (a cache hit keeps its original lookup time), or the evaluation
	// time when no lookup answered. Stale-grace fallbacks are not answers here:
	// they only keep basic login and never confirm a group or privilege.
	// Role freshness (sessions, policy.Authorizer.MaxRoleAge) is measured from it.
	VerifiedAt time.Time
	Reason     string // for audit logs; not for end users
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
// Domain, user and group lists are trimmed and lowercased once here.
func New(cfg Config, gv GroupVerifier) *Policy {
	for _, l := range []*[]string{&cfg.AllowedDomains, &cfg.AllowedUsers, &cfg.AllowedGroups,
		&cfg.AdminUsers, &cfg.AdminGroups, &cfg.ApproverUsers, &cfg.ApproverGroups, &cfg.AuditorUsers, &cfg.AuditorGroups,
		&cfg.SelfApproveUsers, &cfg.RequesterDomains} {
		n := make([]string, len(*l))
		for i, x := range *l {
			n[i] = strings.ToLower(strings.TrimSpace(x))
		}
		*l = n
	}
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
	if !p.cfg.GoogleDirect && (id.Connector == "" || !slices.Contains(p.cfg.AllowedConnectors, id.Connector)) {
		return Decision{Reason: "connector not allowed"}
	}
	email, ok := asciiLower(id.Email)
	at := strings.LastIndexByte(email, '@')
	if !ok || at < 1 || strings.Count(email, "@") != 1 {
		return Decision{Reason: "malformed email"}
	}
	domainOK := slices.Contains(p.cfg.AllowedDomains, email[at+1:])
	hd, ok := asciiLower(id.HostedDomain)
	switch {
	case !ok:
		return Decision{Reason: "malformed hosted domain"}
	case hd != "" && !slices.Contains(p.cfg.AllowedDomains, hd):
		return Decision{Reason: "hosted domain not allowed"}
	case hd == "" && p.cfg.RequireHD && domainOK:
		// An unmanaged Google account can carry any email address: no suffix trust.
		return Decision{Reason: "allowed email domain without hosted domain claim"}
	case hd == "" && p.cfg.RequireHD && !slices.Contains(p.cfg.AllowedUsers, email):
		return Decision{Reason: "no hosted domain claim and not an allowlisted user"}
	case hd == "" && p.cfg.RequireHD:
		// allowlisted external account: falls through to the user allowlist below
	case !domainOK:
		return Decision{Reason: "email domain not allowed"}
	}

	d := Decision{VerifiedAt: p.cfg.Now()}
	v := &d.VerifiedAt
	d.Admin = slices.Contains(p.cfg.AdminUsers, email) || p.anyGroup(ctx, p.cfg.AdminGroups, email, false, v)
	d.Approver = slices.Contains(p.cfg.ApproverUsers, email) || p.anyGroup(ctx, p.cfg.ApproverGroups, email, false, v)
	d.Auditor = slices.Contains(p.cfg.AuditorUsers, email) || p.anyGroup(ctx, p.cfg.AuditorGroups, email, false, v)
	d.SelfApprover = slices.Contains(p.cfg.SelfApproveUsers, email)
	// Requester access is evaluated even for privileged users so the requester
	// group cache is warm and stale fallback covers them during an outage.
	switch {
	case slices.Contains(p.cfg.AllowedUsers, email):
		d.Allowed, d.Requester, d.Reason = true, true, "user allowlist"
	case p.anyGroup(ctx, p.cfg.AllowedGroups, email, true, v):
		d.Allowed, d.Requester, d.Reason = true, true, "requester group"
	case hd != "" && slices.Contains(p.cfg.RequesterDomains, hd):
		d.Allowed, d.Requester, d.Reason = true, true, "requester domain (hd)"
	case len(p.cfg.AllowedUsers) == 0 && len(p.cfg.AllowedGroups) == 0 && p.cfg.AllowAnyDomainUser:
		d.Allowed, d.Requester, d.Reason = true, true, "domain-only mode (AllowAnyDomainUser)"
	default:
		d.Reason = "not allowlisted and not in an allowed group"
	}
	if d.Admin || d.Approver || d.Auditor {
		d.Allowed, d.Reason = true, "privileged role"
	}
	if !d.Allowed {
		d.SelfApprover = false // self_approve never grants login on its own
		return d
	}
	d.Groups = p.verifiedGroups(ctx, email, v)
	return d
}

// CacheTTL is how long a directory answer (and so a session's role set) stays fresh.
func (p *Policy) CacheTTL() time.Duration { return p.cfg.CacheTTL }

// verifiedGroups lists the configured groups the directory confirms (cache-warm after Evaluate).
func (p *Policy) verifiedGroups(ctx context.Context, email string, v *time.Time) []string {
	var out []string
	for _, l := range [][]string{p.cfg.AllowedGroups, p.cfg.AdminGroups, p.cfg.ApproverGroups, p.cfg.AuditorGroups} {
		for _, g := range l {
			g = strings.TrimPrefix(g, "group:")
			if f := "group:" + g; !slices.Contains(out, f) && p.isMember(ctx, g, email, false, v) {
				out = append(out, f)
			}
		}
	}
	return out
}

// asciiLower lowercases s, reporting false if s has any byte outside
// printable ASCII (0x21-0x7e). "" is valid.
func asciiLower(s string) (string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return "", false
		}
	}
	return strings.ToLower(s), true // ASCII-only input: ToLower maps A-Z only
}

func (p *Policy) anyGroup(ctx context.Context, groups []string, email string, staleOK bool, v *time.Time) bool {
	for _, g := range groups {
		if p.isMember(ctx, g, email, staleOK, v) {
			return true
		}
	}
	return false
}

// isMember answers from the cache or the directory and lowers *v to the
// answer's lookup time. Cache entries keep their original lookup time.
func (p *Policy) isMember(ctx context.Context, group, email string, staleOK bool, v *time.Time) bool {
	key := group + "|" + email
	now := p.cfg.Now()
	p.mu.Lock()
	e, ok := p.c[key]
	p.mu.Unlock()
	if ok && now.Sub(e.at) <= p.cfg.CacheTTL {
		if e.at.Before(*v) {
			*v = e.at
		}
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
	if now.Before(*v) {
		*v = now
	}
	return m
}
