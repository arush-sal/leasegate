// Package api is LeaseGate's authenticated /api/v1 surface (spec 10, ADR-0009).
//
// Every route needs a session (W2's Sessions.RequireSession). Every write
// additionally needs CSRF (Sessions.RequireCSRF plus net/http
// CrossOriginProtection), a role, an Idempotency-Key, a body of at most
// MaxBodyBytes and the per-actor write budget. Authorization is
// policy.Authorizer (OPA + Go guards); a mutation's state change, decision
// record, audit append, outbox message and River job commit in ONE
// transaction, and denials record decision + audit in their own (T-28).
package api

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"golang.org/x/time/rate"

	"github.com/arush-sal/leasegate/internal/auth/githublink"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
)

// MaxBodyBytes bounds every write body (64 KiB).
const MaxBodyBytes = 64 << 10

const maxIdempotencyKey = 200

// Sessions is the session layer (internal/auth/session.Manager, W2).
type Sessions interface {
	// RequireSession answers 401 NOT_AUTHORIZED without a valid session and
	// otherwise puts the session.Principal in the request context.
	RequireSession(next http.Handler) http.Handler
	// RequireCSRF answers 403 unless X-CSRF-Token matches the session.
	RequireCSRF(next http.Handler) http.Handler
	// CSRFToken returns the session's CSRF token for GET /me.
	CSRFToken(ctx context.Context) string
}

// JobInserter enqueues River jobs inside the caller's transaction
// (*river.Client[pgx.Tx] from jobs.NewInsertClient).
type JobInserter interface {
	InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error)
}

// Authorizer is the policy layer (*policy.Authorizer); an interface so tests can count evaluations.
type Authorizer interface {
	Authorize(ctx context.Context, actor policy.Actor, req policy.Request) (policy.Decision, error)
	AuthorizeApproval(ctx context.Context, actor policy.Actor, ap policy.Approval) (policy.Decision, error)
	AuthorizeConfiguration(ctx context.Context, actor policy.Actor, c policy.Configuration) (policy.Decision, error)
}

// Deps are the API's collaborators. Store, Authz and Jobs are only touched
// after a request passed session, CSRF, role, bound and body validation.
type Deps struct {
	GitHubLink              githublink.Linker // nil loads LEASEGATE_GITHUB_LINK_*; invalid or absent config disables linking
	Store                   *postgres.Store
	Authz                   Authorizer
	Jobs                    JobInserter
	Sessions                Sessions
	Now                     func() time.Time
	Logger                  *slog.Logger
	Metrics                 *observability.Metrics // optional
	Version, Commit, UIMode string
	DefaultDuration         time.Duration // FLOW-001 request default (6h)
	WritesPerMinute         int           // per actor; <= 0 means 30
	EvidenceTTL             time.Duration // guard evidence TTL for read-time eligibility; <= 0 means 24h
	Catalog                 []CatalogItem // requestable catalog (LoadCatalog(policies.Bundle))
	BuildReview             ReviewBuilder // nil means awsiam.BuildReview
	// Integrations serves IntegrationRoutes (Slack, Jira) outside the session
	// and CSRF layers; it authenticates every call itself (signature or shared
	// secret). Nil answers 401 NOT_AUTHORIZED.
	Integrations http.Handler
	// Phase 5 (workstream A).
	PublicURL          string        // portal base URL for channel links (no trailing slash)
	ApprovalTimeout    time.Duration // FLOW-002 PENDING_APPROVAL deadline; <= 0 means 24h
	EmergencyMaxPerDay int           // FLOW-004 emergency grants per beneficiary per 24 h; <= 0 means 3
	AdminConfig        AdminConfig   // GET /admin/config: non-secret effective configuration
	EnabledProviders   []string      // providers served by this deployment (GET /me enabled_providers); "mock" only in mock/fake mode
	ProvidersMode      string        // "mock" or "fake" serves GET /mock/requestables (never production); anything else 404s it
}

// Route is one served method + pattern (OpenAPI contract test).
type Route struct{ Method, Pattern string }

type handlerFunc func(s *server, w http.ResponseWriter, r *http.Request, p session.Principal) error

type route struct {
	method, pattern string
	roles           []domain.Role // any of; nil = any session
	h               handlerFunc
}

var (
	requesterOrAdmin = []domain.Role{domain.RoleRequester, domain.RoleAdmin}
	approverOnly     = []domain.Role{domain.RoleApprover}
	adminOnly        = []domain.Role{domain.RoleAdmin}
	auditReaders     = []domain.Role{domain.RoleAuditor, domain.RoleAdmin}
	channelLinkers   = []domain.Role{domain.RoleRequester, domain.RoleApprover, domain.RoleAdmin}
)

var table = []route{
	{http.MethodGet, "/api/v1/me", nil, (*server).me},
	{http.MethodGet, "/api/v1/version", nil, (*server).version},
	{http.MethodGet, "/api/v1/requests", nil, (*server).listRequests},
	{http.MethodPost, "/api/v1/requests", requesterOrAdmin, (*server).createRequest},
	{http.MethodGet, "/api/v1/requests/{id}", nil, (*server).getRequest},
	{http.MethodPost, "/api/v1/requests/{id}/cancel", requesterOrAdmin, (*server).cancelRequest},
	{http.MethodPost, "/api/v1/requests/{id}/approve", approverOnly, (*server).approveRequest},
	{http.MethodPost, "/api/v1/requests/{id}/reject", approverOnly, (*server).rejectRequest},
	{http.MethodGet, "/api/v1/grants", nil, (*server).listGrants},
	{http.MethodGet, "/api/v1/grants/{id}", nil, (*server).getGrant},
	{http.MethodPost, "/api/v1/grants/{id}/surrender", requesterOrAdmin, (*server).surrenderGrant},
	{http.MethodPost, "/api/v1/admin/grants/{id}/revoke", adminOnly, (*server).adminRevokeGrant},
	{http.MethodPost, "/api/v1/admin/grants/{id}/force-revoke", adminOnly, (*server).forceRevokeGrant},
	{http.MethodPost, "/api/v1/admin/grants/{id}/retry-revoke", adminOnly, (*server).retryRevokeGrant},
	{http.MethodPost, "/api/v1/admin/emergency-grants", adminOnly, (*server).createEmergencyGrant},
	{http.MethodGet, "/api/v1/audit", auditReaders, (*server).listAudit},
	{http.MethodGet, "/api/v1/operations/{id}", nil, (*server).getOperation},
	{http.MethodGet, "/api/v1/catalog", nil, (*server).listCatalog},
	{http.MethodGet, "/api/v1/resources", nil, (*server).listResources},
	{http.MethodGet, "/api/v1/mock/requestables", requesterOrAdmin, (*server).mockRequestables},
	{http.MethodGet, "/api/v1/iam/policy-analysis", requesterOrAdmin, (*server).analyzePolicy},
	{http.MethodPost, "/api/v1/admin/resources/{id}/selection", adminOnly, (*server).selectResource},
	{http.MethodGet, "/api/v1/admin/scopes", adminOnly, (*server).listScopes},
	{http.MethodPost, "/api/v1/admin/scopes", adminOnly, (*server).registerScope},
	{http.MethodPost, "/api/v1/admin/scopes/{id}/eks-allowlist", adminOnly, (*server).updateEKSAllowlist},
	{http.MethodGet, "/api/v1/eks/clusters", nil, (*server).listEKSClusters},
	{http.MethodGet, "/api/v1/github/orgs", nil, (*server).listGitHubOrgs},
	{http.MethodGet, "/api/v1/github/link", nil, (*server).getGitHubLink},
	{http.MethodGet, "/api/v1/github/link/authorize", requesterOrAdmin, (*server).authorizeGitHubLink},
	{http.MethodPost, "/api/v1/github/link/complete", requesterOrAdmin, (*server).completeGitHubLink},
	{http.MethodGet, "/api/v1/admin/drift-events", auditReaders, (*server).listDriftEvents},
	{http.MethodPost, "/api/v1/admin/drift-events/{id}/review", adminOnly, (*server).reviewDriftEvent},
	{http.MethodGet, "/api/v1/admin/identities", adminOnly, (*server).listIdentities},
	{http.MethodGet, "/api/v1/admin/identities/{id}/end-all", adminOnly, (*server).previewEndAll},
	{http.MethodPost, "/api/v1/admin/identities/{id}/end-all", adminOnly, (*server).endAll},
	{http.MethodPost, "/api/v1/admin/identities/{id}/enable", adminOnly, (*server).enableIdentity},
	{http.MethodGet, "/api/v1/admin/identity-mappings", adminOnly, (*server).listMappings},
	{http.MethodPost, "/api/v1/admin/identity-mappings", adminOnly, (*server).createMapping},
	{http.MethodPost, "/api/v1/admin/identity-mappings/{id}/revoke", adminOnly, (*server).revokeMapping},
	// Phase 5 (phase5.go).
	{http.MethodPost, "/api/v1/grants/{id}/extend", requesterOrAdmin, (*server).extendGrant},
	{http.MethodGet, "/api/v1/admin/protected-resources", auditReaders, (*server).listProtectedResources},
	{http.MethodGet, "/api/v1/admin/config", adminOnly, (*server).adminConfig},
	{http.MethodGet, "/api/v1/notifications", nil, (*server).listNotifications},
	{http.MethodGet, "/api/v1/channels/slack/link", nil, (*server).getSlackLink},
	{http.MethodGet, "/api/v1/channels/slack/link/start", channelLinkers, (*server).startSlackLink},
}

// integrationRoutes are served by Deps.Integrations without a session.
var integrationRoutes = []Route{
	{http.MethodPost, "/api/v1/integrations/slack/commands"},
	{http.MethodPost, "/api/v1/integrations/slack/interactions"},
	{http.MethodPost, "/api/v1/integrations/jira/webhook"},
}

// IntegrationRoutes lists the signature-authenticated channel routes.
func IntegrationRoutes() []Route { return slices.Clone(integrationRoutes) }

// Routes lists every served route.
func Routes() []Route {
	out := make([]Route, len(table))
	for i, r := range table {
		out[i] = Route{r.method, r.pattern}
	}
	return out
}

type server struct {
	d       Deps
	limiter *limiter
}

// New returns the /api/ handler. Unknown /api paths are a JSON 404.
func New(d Deps) http.Handler {
	d = withDefaults(d)
	s := &server{d: d, limiter: newLimiter(d.WritesPerMinute)}
	cop := http.NewCrossOriginProtection()
	mux := http.NewServeMux()
	for _, rt := range table {
		h := s.wrap(rt)
		if rt.method != http.MethodGet {
			h = d.Sessions.RequireCSRF(cop.Handler(h))
		}
		mux.Handle(rt.method+" "+rt.pattern, d.Sessions.RequireSession(h))
	}
	integrations := d.Integrations
	if integrations == nil {
		integrations = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.fail(w, r, errf(http.StatusUnauthorized, domain.ErrCodeNotAuthorized, "integration not configured"))
		})
	}
	for _, rt := range integrationRoutes {
		mux.Handle(rt.Method+" "+rt.Pattern, integrations)
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, errf(http.StatusNotFound, domain.ErrCodeNotFound, "no such API route"))
	})
	return observability.Correlate(mux)
}

func withDefaults(d Deps) Deps {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Logger == nil {
		d.Logger = slog.New(slog.DiscardHandler)
	}
	if d.DefaultDuration <= 0 {
		d.DefaultDuration = 6 * time.Hour
	}
	if d.WritesPerMinute <= 0 {
		d.WritesPerMinute = 30
	}
	if d.EvidenceTTL <= 0 {
		d.EvidenceTTL = 24 * time.Hour
	}
	if d.BuildReview == nil {
		d.BuildReview = awsiam.BuildReview
	}
	if d.GitHubLink == nil {
		d.GitHubLink, _ = config.LoadGitHubLink(os.Getenv) // invalid configuration stays unavailable
	}
	if d.ApprovalTimeout <= 0 {
		d.ApprovalTimeout = 24 * time.Hour
	}
	if d.EmergencyMaxPerDay <= 0 {
		d.EmergencyMaxPerDay = 3
	}
	return d
}

func (s *server) wrap(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := session.FromContext(r.Context())
		if !ok { // RequireSession guarantees a principal; fail closed anyway
			s.fail(w, r, errf(http.StatusUnauthorized, domain.ErrCodeNotAuthorized, "session required"))
			return
		}
		if rt.roles != nil && !slices.ContainsFunc(rt.roles, p.Has) {
			s.fail(w, r, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "role required: %v", rt.roles))
			return
		}
		if rt.method != http.MethodGet {
			if wait, ok := s.limiter.allow(p.IdentityID, s.d.Now()); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
				s.fail(w, r, errf(http.StatusTooManyRequests, domain.ErrCodeRateLimited, "write budget exhausted"))
				return
			}
			if k := r.Header.Get("Idempotency-Key"); !validKey(k) {
				s.fail(w, r, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "Idempotency-Key header (1-%d printable ASCII) required", maxIdempotencyKey))
				return
			}
			if r.ContentLength > MaxBodyBytes {
				s.fail(w, r, errf(http.StatusRequestEntityTooLarge, domain.ErrCodeInvalidRequest, "body exceeds %d bytes", MaxBodyBytes))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
		}
		if err := rt.h(s, w, r, p); err != nil {
			s.fail(w, r, err)
		}
	})
}

func validKey(k string) bool {
	if k == "" || len(k) > maxIdempotencyKey {
		return false
	}
	for _, c := range []byte(k) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// limiter is the per-actor write budget; allow returns the refill interval for Retry-After.
// Actors idle for a full refill window (one minute) hold a full bucket, the
// same as a new limiter, so a sweep at most once a minute drops them.
// ponytail: in-process map, per replica; move to a shared store if replicas grow.
type limiter struct {
	mu    sync.Mutex
	per   int
	m     map[uuid.UUID]*actorBudget
	swept time.Time
}

type actorBudget struct {
	lim  *rate.Limiter
	seen time.Time
}

func newLimiter(per int) *limiter { return &limiter{per: per, m: map[uuid.UUID]*actorBudget{}} }

func (l *limiter) allow(id uuid.UUID, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) >= time.Minute {
		for k, b := range l.m {
			if now.Sub(b.seen) >= time.Minute {
				delete(l.m, k)
			}
		}
		l.swept = now
	}
	b, ok := l.m[id]
	if !ok {
		b = &actorBudget{lim: rate.NewLimiter(rate.Every(time.Minute/time.Duration(l.per)), l.per)}
		l.m[id] = b
	}
	b.seen = now
	return time.Minute / time.Duration(l.per), b.lim.AllowN(now, 1)
}

// privileged principals read every request and grant.
func privileged(p session.Principal) bool {
	return p.Has(domain.RoleApprover) || p.Has(domain.RoleAdmin) || p.Has(domain.RoleAuditor)
}
