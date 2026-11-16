// Package session is LeaseGate's server-side session manager (ADR-0010;
// login-denial audit pseudonyms are ADR-0013).
//
// Login is OIDC code flow against Dex. A random pre-login cookie keys a
// single-use auth_requests row (state, nonce, PKCE verifier); the callback
// deletes that row, verifies the identity, applies the allow policy and only
// then mints a brand new session token (never the pre-login one). Only SHA-256
// hashes of tokens are stored. The CSRF token is HMAC(session token), so it can
// be re-derived for the UI without being stored in clear.
//
// Logs go to the injected application logger and carry fixed error classes
// and the correlation id, never error text: wrapped database and token
// endpoint errors can carry upstream response bodies.
package session

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/oidc"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Config is config.Config.Session (an identical anonymous struct type).
type Config = struct {
	IdleTTL, AbsoluteTTL time.Duration
	InsecureDevCookies   bool // dev + loopback PublicURL only
	AuditPseudonymKey    string
}

const authRequestTTL = 10 * time.Minute

// codeInternal answers server faults (api.codeInternal; ADR-0009).
const codeInternal domain.ErrorCode = "INTERNAL_ERROR"

// Login denial reason codes (audit_events.reason of session.login.denied).
const (
	denyPolicy   = "POLICY_DENIED"
	denyOIDC     = "OIDC_FAILED"
	denyDisabled = "IDENTITY_DISABLED"
)

// CookieName and LoginCookieName name the session and pre-login cookies. __Host- needs Secure, so the
// dev-only insecure mode drops the prefix with it.
// CookieName is the session cookie name.
func CookieName(insecureDev bool) string { return cookieName("leasegate_session", insecureDev) }

// LoginCookieName is the pre-login cookie name.
func LoginCookieName(insecureDev bool) string { return cookieName("leasegate_login", insecureDev) }

func cookieName(n string, insecureDev bool) string {
	if insecureDev {
		return n
	}
	return "__Host-" + n
}

type authenticator interface {
	Issuer() string
	AuthStart() (oidc.AuthRequest, error)
	Complete(ctx context.Context, ar oidc.AuthRequest, gotState, code string) (*oidc.Identity, error)
}

// Manager issues, validates and revokes sessions.
type Manager struct {
	st     *postgres.Store
	oc     authenticator
	pol    *authpolicy.Policy
	cfg    Config
	public *url.URL
	now    func() time.Time
	log    *slog.Logger
}

// NewManager builds a Manager. now defaults to time.Now and log (the
// application's redacting logger) to slog.Default().
func NewManager(st *postgres.Store, oc *oidc.Client, pol *authpolicy.Policy, cfg Config, public *url.URL, now func() time.Time, log *slog.Logger) *Manager {
	return newManager(st, oc, pol, cfg, public, now, log)
}

func newManager(st *postgres.Store, oc authenticator, pol *authpolicy.Policy, cfg Config, public *url.URL, now func() time.Time, log *slog.Logger) *Manager {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	if cfg.AuditPseudonymKey == "" { // fail closed: never fall back to unkeyed pseudonyms
		cfg.AuditPseudonymKey = rand.Text() + rand.Text()
	}
	return &Manager{st: st, oc: oc, pol: pol, cfg: cfg, public: public, now: now, log: log}
}

// Routes registers GET /auth/login, GET /auth/callback and POST /auth/logout.
func (m *Manager) Routes(mux *http.ServeMux) {
	mux.Handle("GET /auth/login", observability.Correlate(http.HandlerFunc(m.login)))
	mux.Handle("GET /auth/callback", observability.Correlate(http.HandlerFunc(m.callback)))
	mux.Handle("POST /auth/logout", observability.Correlate(m.RequireSession(m.RequireCSRF(http.HandlerFunc(m.logout)))))
}

// logErr logs a server fault by error class and correlation id only.
func (m *Manager) logErr(ctx context.Context, msg string, err error) {
	m.log.ErrorContext(ctx, msg, "error_class", observability.ErrClass(err), "correlation_id", observability.CorrelationID(ctx))
}

func hash(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// csrfFor derives the CSRF token from the session token.
func csrfFor(sessionToken string) string {
	mac := hmac.New(sha256.New, []byte(sessionToken))
	mac.Write([]byte("leasegate-csrf-v1"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func writeErr(w http.ResponseWriter, status int, code domain.ErrorCode, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": string(code), "message": msg})
}

// Browser login failure codes (GET <PUBLIC_URL>/login?error=<code>). The SPA maps only these to messages;
// a disabled identity is not_permitted so the page never reveals whether an identity exists.
const (
	loginExpired      = "login_expired"
	loginFailed       = "login_failed"
	loginNotPermitted = "not_permitted"
	loginUnavailable  = "unavailable"
)

// loginFail answers a login or callback failure: a browser navigation (Accept: text/html) is sent to the
// SPA login page with a fixed code, every other client keeps the JSON error.
func (m *Manager) loginFail(w http.ResponseWriter, r *http.Request, status int, code domain.ErrorCode, msg, browserCode string) {
	if m.public != nil && strings.Contains(r.Header.Get("Accept"), "text/html") {
		u := *m.public
		u.Path, u.RawPath, u.RawQuery, u.Fragment = strings.TrimRight(u.Path, "/")+"/login", "", url.Values{"error": {browserCode}}.Encode(), ""
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}
	writeErr(w, status, code, msg)
}

func (m *Manager) setCookie(w http.ResponseWriter, name, val string, maxAge int) {
	//nolint:gosec // Secure is false only in config-validated dev loopback mode.
	http.SetCookie(w, &http.Cookie{Name: name, Value: val, Path: "/", MaxAge: maxAge, HttpOnly: true,
		Secure: !m.cfg.InsecureDevCookies, SameSite: http.SameSiteLaxMode})
}

// safeReturnTo accepts only same-site absolute paths (no open redirect).
func safeReturnTo(s string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "\\\r\n\t") {
		return "/"
	}
	return s
}

func (m *Manager) login(w http.ResponseWriter, r *http.Request) {
	ar, err := m.oc.AuthStart()
	tok, err2 := randToken()
	if err != nil || err2 != nil {
		m.loginFail(w, r, http.StatusInternalServerError, codeInternal, "login unavailable", loginUnavailable)
		return
	}
	now := m.now()
	q := db.New(m.st.Pool)
	_ = q.DeleteExpiredAuthRequests(r.Context(), now) // housekeeping; failure is harmless
	if err := q.CreateAuthRequest(r.Context(), db.CreateAuthRequestParams{TokenHash: hash(tok), State: ar.State, Nonce: ar.Nonce,
		Verifier: ar.Verifier, ReturnTo: safeReturnTo(r.URL.Query().Get("return_to")), ExpiresAt: now.Add(authRequestTTL)}); err != nil {
		m.logErr(r.Context(), "auth request insert", err)
		m.loginFail(w, r, http.StatusInternalServerError, codeInternal, "login unavailable", loginUnavailable)
		return
	}
	m.setCookie(w, LoginCookieName(m.cfg.InsecureDevCookies), tok, int(authRequestTTL/time.Second))
	http.Redirect(w, r, ar.URL, http.StatusFound)
}

func (m *Manager) callback(w http.ResponseWriter, r *http.Request) {
	lc, err := r.Cookie(LoginCookieName(m.cfg.InsecureDevCookies))
	if err != nil || lc.Value == "" {
		m.loginFail(w, r, http.StatusBadRequest, domain.ErrCodeInvalidRequest, "login not started or already used", loginExpired)
		return
	}
	m.setCookie(w, LoginCookieName(m.cfg.InsecureDevCookies), "", -1)
	ctx, q := r.Context(), db.New(m.st.Pool)
	// Deleting on read makes the callback single-use, even when later checks fail.
	row, err := q.ConsumeAuthRequest(ctx, db.ConsumeAuthRequestParams{TokenHash: hash(lc.Value), Now: m.now()})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		m.loginFail(w, r, http.StatusBadRequest, domain.ErrCodeInvalidRequest, "login not started or already used", loginExpired)
		return
	case err != nil:
		m.logErr(ctx, "auth request consume", err)
		m.loginFail(w, r, http.StatusInternalServerError, codeInternal, "login unavailable", loginUnavailable)
		return
	}
	qv := r.URL.Query()
	id, err := m.oc.Complete(ctx, oidc.AuthRequest{State: row.State, Nonce: row.Nonce, Verifier: row.Verifier}, qv.Get("state"), qv.Get("code"))
	if err != nil {
		m.log.WarnContext(ctx, "oidc login failed", "error_class", oidc.Class(err), "correlation_id", observability.CorrelationID(ctx))
		m.auditDenied(ctx, q, denyOIDC, nil, "")
		m.loginFail(w, r, http.StatusBadRequest, domain.ErrCodeInvalidRequest, "login failed", loginFailed)
		return
	}
	d := m.pol.Evaluate(ctx, id)
	if !d.Allowed {
		m.log.WarnContext(ctx, "login denied", "reason", d.Reason, "correlation_id", observability.CorrelationID(ctx))
		m.auditDenied(ctx, q, denyPolicy, id, d.Reason)
		m.loginFail(w, r, http.StatusForbidden, domain.ErrCodeNotAuthorized, "not permitted to use LeaseGate", loginNotPermitted)
		return
	}
	// Identity upsert (which locks the identity row), session and audit commit together.
	var tok string
	disabled := false
	err = m.st.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		ident, err := q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: m.oc.Issuer(), Subject: id.Subject,
			UpstreamSubject: nonEmpty(id.UpstreamSubject), ConnectorID: id.Connector, Email: id.Email, VerifiedDomain: nonEmpty(id.HostedDomain)})
		if err != nil {
			return err
		}
		if ident.Status != "active" {
			disabled = true
			return m.appendDenied(ctx, q, denyDisabled, id, "")
		}
		if tok, _, err = m.Issue(ctx, q, ident.ID, d); err != nil {
			return err
		}
		_, err = audit.Append(ctx, q, audit.Event{EntityType: "identity", EntityID: ident.ID, Action: "session.login",
			ActorID: &ident.ID, ActorKind: domain.ActorUser, Origin: audit.OriginWeb,
			After: map[string]any{"roles": roleStrings(rolesFor(d))}, OccurredAt: m.now()})
		return err
	})
	switch {
	case err != nil:
		m.logErr(ctx, "session issue", err)
		m.loginFail(w, r, http.StatusInternalServerError, codeInternal, "login unavailable", loginUnavailable)
		return
	case disabled:
		m.loginFail(w, r, http.StatusForbidden, domain.ErrCodeNotAuthorized, "identity disabled", loginNotPermitted)
		return
	}
	m.setCookie(w, CookieName(m.cfg.InsecureDevCookies), tok, int(m.cfg.AbsoluteTTL/time.Second))
	http.Redirect(w, r, row.ReturnTo, http.StatusFound)
}

// pseudonym is HMAC-SHA256 under the server key (ADR-0013).
func (m *Manager) pseudonym(s string) string {
	mac := hmac.New(sha256.New, []byte(m.cfg.AuditPseudonymKey))
	mac.Write([]byte(s))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// appendDenied audits a refused login on its own "login" entity. Only
// keyed pseudonyms of the issuer-scoped subject and the lowercased email are stored.
func (m *Manager) appendDenied(ctx context.Context, q *db.Queries, code string, id *oidc.Identity, policyReason string) error {
	after := map[string]any{"code": code}
	if id != nil {
		after["subject_hmac"] = m.pseudonym(m.oc.Issuer() + "\n" + id.Subject)
		after["email_hmac"] = m.pseudonym(strings.ToLower(id.Email))
	}
	if policyReason != "" {
		after["policy_reason"] = policyReason // fixed policy wording, no PII
	}
	_, err := audit.Append(ctx, q, audit.Event{EntityType: "login", EntityID: uuid.New(), Action: "session.login.denied",
		ActorKind: domain.ActorUser, Origin: audit.OriginWeb, Reason: code, After: after, OccurredAt: m.now()})
	return err
}

// auditDenied records a denial outside any session write; the login is
// refused either way, so a failure is only logged.
func (m *Manager) auditDenied(ctx context.Context, q *db.Queries, code string, id *oidc.Identity, policyReason string) {
	if err := m.appendDenied(ctx, q, code, id, policyReason); err != nil {
		m.logErr(ctx, "login denial audit", err)
	}
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// RolesFor is the role set of an access decision (channels resolve a linked
// identity's roles fresh with it, Phase 5).
func RolesFor(d authpolicy.Decision) []domain.Role { return rolesFor(d) }

func rolesFor(d authpolicy.Decision) []domain.Role {
	var r []domain.Role
	if d.Requester {
		r = append(r, domain.RoleRequester)
	}
	for _, x := range []struct {
		on bool
		r  domain.Role
	}{{d.Approver, domain.RoleApprover}, {d.Admin, domain.RoleAdmin}, {d.Auditor, domain.RoleAuditor}, {d.SelfApprover, domain.RoleSelfApprover}} {
		if x.on {
			r = append(r, x.r)
		}
	}
	return r
}

func roleStrings(r []domain.Role) []string {
	out := make([]string, len(r))
	for i, x := range r {
		out[i] = string(x)
	}
	return out
}

// Issue creates a session for identityID with the roles of d and returns the
// raw session token (cookie value) and CSRF token. Tokens are random and new
// on every call; only their hashes are stored. The session's groups are as old
// as d.VerifiedAt (the directory lookup time, not now); a zero VerifiedAt stores
// none, so the first request re-evaluates and privileged actions see stale roles.
func (m *Manager) Issue(ctx context.Context, q *db.Queries, identityID uuid.UUID, d authpolicy.Decision) (cookie, csrf string, err error) {
	if cookie, err = randToken(); err != nil {
		return "", "", err
	}
	csrf = csrfFor(cookie)
	now := m.now()
	abs := now.Add(m.cfg.AbsoluteTTL)
	groups := d.Groups
	if groups == nil {
		groups = []string{}
	}
	var verified *time.Time
	if !d.VerifiedAt.IsZero() {
		verified = &d.VerifiedAt
	}
	_, err = q.CreateSession(ctx, db.CreateSessionParams{TokenHash: hash(cookie), CsrfHash: hash(csrf), IdentityID: identityID,
		Roles: roleStrings(rolesFor(d)), Groups: groups, GroupsVerifiedAt: verified,
		IdleExpiresAt: earlier(now.Add(m.cfg.IdleTTL), abs), AbsoluteExpiresAt: abs, Now: now})
	return cookie, csrf, err
}

type csrfCtxKey struct{}

var csrfKey csrfCtxKey

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// CSRFToken returns the CSRF token of the request's session ("" without one).
func (m *Manager) CSRFToken(ctx context.Context) string {
	s, _ := ctx.Value(csrfKey).(string)
	return s
}

// RequireSession authenticates the request or answers 401 NOT_AUTHORIZED. A
// session whose group data is older than the policy cache TTL is re-evaluated
// first: lost privileges are dropped (and persisted), and a user who no longer
// passes the allow policy loses the session.
func (m *Manager) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deny := func() { writeErr(w, http.StatusUnauthorized, domain.ErrCodeNotAuthorized, "authentication required") }
		c, err := r.Cookie(CookieName(m.cfg.InsecureDevCookies))
		if err != nil || c.Value == "" {
			deny()
			return
		}
		ctx, q, now := r.Context(), db.New(m.st.Pool), m.now()
		s, err := q.GetSessionByTokenHash(ctx, hash(c.Value))
		if errors.Is(err, pgx.ErrNoRows) {
			deny()
			return
		} else if err != nil {
			m.logErr(ctx, "session lookup", err)
			writeErr(w, http.StatusInternalServerError, codeInternal, "session lookup failed")
			return
		}
		if s.RevokedAt != nil || !now.Before(s.IdleExpiresAt) || !now.Before(s.AbsoluteExpiresAt) || s.IdentityStatus != "active" {
			deny()
			return
		}
		roles, groups, verified := s.Roles, s.Groups, s.GroupsVerifiedAt
		if verified == nil || now.Sub(*verified) > m.pol.CacheTTL() {
			d := m.pol.Evaluate(ctx, &oidc.Identity{Subject: s.Subject, Email: s.Email, Connector: s.ConnectorID,
				HostedDomain: deref(s.VerifiedDomain), UpstreamSubject: deref(s.UpstreamSubject)})
			if !d.Allowed {
				if err := q.RevokeSession(ctx, db.RevokeSessionParams{Now: now, ID: s.ID}); err != nil {
					m.logErr(ctx, "session revoke after policy denial", err) // denied either way
				}
				deny()
				return
			}
			roles, groups, verified = roleStrings(rolesFor(d)), append([]string{}, d.Groups...), &d.VerifiedAt
			if err := q.UpdateSessionRoles(ctx, db.UpdateSessionRolesParams{ID: s.ID, Roles: roles, Groups: groups, GroupsVerifiedAt: verified}); err != nil {
				m.logErr(ctx, "session role refresh", err)
				writeErr(w, http.StatusInternalServerError, codeInternal, "session refresh failed")
				return
			}
		}
		if err := q.TouchSession(ctx, db.TouchSessionParams{ID: s.ID, Now: now, IdleExpiresAt: now.Add(m.cfg.IdleTTL)}); err != nil {
			m.logErr(ctx, "session touch", err)
		}
		p := Principal{SessionID: s.ID, IdentityID: s.IdentityID, Issuer: s.Issuer, Subject: s.Subject, Email: s.Email, Groups: groups}
		for _, x := range roles {
			if slices.Contains(domain.Roles, domain.Role(x)) {
				p.Roles = append(p.Roles, domain.Role(x))
			}
		}
		if verified != nil {
			p.GroupsVerifiedAt = *verified
		}
		ctx = context.WithValue(WithPrincipal(ctx, p), csrfKey, csrfFor(c.Value))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// RequireCSRF must sit inside RequireSession. Unsafe methods need a same-origin
// request (http.CrossOriginProtection) and X-CSRF-Token equal to the session's token.
func (m *Manager) RequireCSRF(next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	if m.public != nil {
		_ = cop.AddTrustedOrigin(m.public.Scheme + "://" + m.public.Host)
	}
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeErr(w, http.StatusForbidden, domain.ErrCodeNotAuthorized, "cross-origin request rejected")
	}))
	return cop.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		want := m.CSRFToken(r.Context())
		got := r.Header.Get("X-CSRF-Token")
		if want == "" || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			writeErr(w, http.StatusForbidden, domain.ErrCodeNotAuthorized, "missing or invalid CSRF token")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func (m *Manager) logout(w http.ResponseWriter, r *http.Request) {
	p, ok := FromContext(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, domain.ErrCodeNotAuthorized, "authentication required")
		return
	}
	err := m.st.InTx(r.Context(), func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if _, err := q.LockIdentity(ctx, p.IdentityID); err != nil { // serializes the identity's audit chain
			return err
		}
		if err := q.RevokeSession(ctx, db.RevokeSessionParams{Now: m.now(), ID: p.SessionID}); err != nil {
			return err
		}
		_, err := audit.Append(ctx, q, audit.Event{EntityType: "identity", EntityID: p.IdentityID, Action: "session.logout",
			ActorID: &p.IdentityID, ActorKind: domain.ActorUser, Origin: audit.OriginWeb, OccurredAt: m.now()})
		return err
	})
	if err != nil {
		m.logErr(r.Context(), "logout", err)
		writeErr(w, http.StatusInternalServerError, codeInternal, "logout failed")
		return
	}
	m.setCookie(w, CookieName(m.cfg.InsecureDevCookies), "", -1)
	w.WriteHeader(http.StatusNoContent)
}
