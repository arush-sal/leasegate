// Package config loads LeaseGate's process configuration from the
// environment. Every field F is read from LEASEGATE_<UPPER_SNAKE_PATH> (for
// example Jobs.JobTimeout -> LEASEGATE_JOBS_JOB_TIMEOUT); lists are
// comma-separated; any string may instead come from <NAME>_FILE (secrets).
// Defaults are safe and validation fails closed: Env defaults to production,
// and production rejects every dev-only knob, including the mock provider
// (production runs with LEASEGATE_PROVIDERS_MODE=none).
package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/arush-sal/leasegate/internal/guard"
)

// Environments.
const (
	EnvDev        = "dev"
	EnvStaging    = "staging" // production-shaped, but allows the mock provider and static directory (ADR-0021)
	EnvProduction = "production"
)

// Provider modes (LEASEGATE_PROVIDERS_MODE).
const (
	ProvidersNone = "none"
	ProvidersMock = "mock" // the mock provider (dev and staging)
	// ProvidersFake adds in-process AWS IAM, EKS and GitHub fakes seeded with
	// dev fixtures (internal/devfakes) to the mock provider; dev only.
	ProvidersFake = "fake"
)

const minPseudonymKey = 32

// Config is the whole process configuration.
type Config struct {
	Env         string // "dev" | "staging" | "production"; dev-only knobs below fail validation outside dev (mock/static: production only)
	DatabaseURL string
	// DatabaseAppRole, when set, is the DML-only role `leasegate migrate` grants least privilege to (the migrate
	// connection is then the owner). DatabaseAllowOwnerRole lets production doctor pass while connected as an owner.
	DatabaseAppRole        string
	DatabaseAllowOwnerRole bool
	ScopesFile             string // LEASEGATE_SCOPES_FILE: declarative provider scopes applied by `leasegate migrate`
	PublicURL              *url.URL
	HTTPAddr, MetricsAddr  string
	// ShutdownTimeout bounds the graceful HTTP drain after SIGTERM. The chart's terminationGracePeriodSeconds
	// covers preStop sleep + this + headroom, so in-flight requests finish before SIGKILL.
	ShutdownTimeout time.Duration
	LogLevel        slog.Level
	OIDC            struct {
		Mode, Issuer, ClientID, ClientSecret, RedirectURL string // Mode: dex | google (oidc.go)
		RequireHostedDomain                               bool   // default: Mode == google (oidc.go)
	}
	Auth struct {
		AllowedDomains, AllowedConnectors, AllowedUsers, AllowedGroups, AdminUsers, AdminGroups, ApproverUsers,
		ApproverGroups, AuditorUsers, AuditorGroups, SelfApproveUsers []string
		// RequesterDomains: hd values whose accounts may log in as requester (subset of AllowedDomains; needs the hd check).
		RequesterDomains               []string
		AllowAnyDomainUser             bool
		GroupCacheTTL, GroupStaleGrace time.Duration
	}
	Directory struct {
		Mode                                                  string // google | static (dev) | none (no group rules anywhere)
		ServiceAccountFile, AdminSubject, BaseURL, StaticFile string
	}
	Session struct {
		IdleTTL, AbsoluteTTL time.Duration
		InsecureDevCookies   bool // dev + loopback PublicURL only
		// AuditPseudonymKey keys the HMAC pseudonyms in login-denial audit events (ADR-0013). Required
		// (>= 32 bytes) in production; dev generates one per process.
		AuditPseudonymKey string
	}
	Guard  struct{ EvidenceTTL time.Duration }
	Policy struct {
		EvalTimeout, MaxRoleAge time.Duration
		DefaultRequestDuration  time.Duration // FLOW-001
		DataFile                string        // LEASEGATE_POLICY_DATA_FILE: policy data overlay (approver groups), YAML or JSON
	}
	Jobs struct {
		Grace, ReconcileEvery, OverdueEvery, JobTimeout, RescueAfter, DiscardedRetention, VerifyTimeout, InviteTTL time.Duration
		MaxWorkers                                                                                                 int
		// DiscoveryBudget is how long a discovery job reads chunks before it checkpoints and continues in a new
		// run; below JobTimeout so the chunk in flight still fits. Unset: 2/3 of JobTimeout (40s by default).
		DiscoveryBudget time.Duration
	}
	Outbox struct {
		PollEvery, Lease time.Duration
		MaxAttempts      int
	}
	Providers struct {
		Mode          string // ProvidersMock (not production), ProvidersFake (dev only) or ProvidersNone
		MockStatePath string
		// AWS is the IAM provider for one account. Credentials come from the
		// SDK default chain at runtime, never from LeaseGate configuration.
		AWS struct {
			Enabled           bool
			AccountID, Region string
			// Endpoint overrides the IAM endpoint for a local LocalStack smoke
			// test only: dev, loopback, and AllowCustomEndpoint required.
			Endpoint            string
			AllowCustomEndpoint bool
		}
		// EKS is the access entry provider for one account across Regions
		// (registered clusters are approved eks scopes). Credentials come from
		// the SDK default chain. Endpoint is the same dev-only loopback knob
		// as AWS.Endpoint (LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT).
		EKS struct {
			Enabled   bool
			AccountID string
			Regions   []string
			Endpoint  string
		}
		// Github is the GitHub App provider (worker only; workstream A,
		// validateGithubApp). PrivateKey is the App's PEM key, set only through
		// LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE on the worker; it never
		// reaches the API process, the UI or logs. Installation ids come from
		// approved github scopes (external_id), not from configuration.
		Github struct {
			Enabled           bool
			AppID, PrivateKey string
			// Endpoint overrides https://api.github.com for local fakes only: dev and loopback.
			Endpoint string
		}
	}
	// GithubLink is the GitHub App's user OAuth client used by the API to link
	// a signed-in identity to an authenticated GitHub account (GH-012;
	// workstream B, validateGithubLink). The user token is used once for
	// GET /user and discarded; it is never a provider write credential.
	GithubLink struct {
		ClientID, ClientSecret string
		// AuthEndpoint / Endpoint override https://github.com and https://api.github.com for local fakes only.
		AuthEndpoint, Endpoint string
	}
	RateLimit struct{ WritesPerActorPerMinute int }
	// Approval is FLOW-002: PENDING_APPROVAL becomes TIMED_OUT after Timeout;
	// approvers are reminded every ReminderEvery until then (workstream A).
	Approval struct{ Timeout, ReminderEvery time.Duration }
	// Emergency caps admin emergency grants (FLOW-004): at most MaxPerDay per
	// beneficiary per 24 h, on top of the 3600 s hard cap (workstream A).
	Emergency struct{ MaxPerDay int }
	// Email is the SMTP notification sink (worker only; workstream A). Password
	// only through LEASEGATE_EMAIL_PASSWORD_FILE in production; never logged.
	Email struct {
		Enabled                            bool
		SMTPAddr, From, Username, Password string
		StartTLS                           bool
	}
	// Slack is the Slack app (workstream B). SigningSecret verifies requests in
	// the API; BotToken posts notifications from the worker only. Endpoint
	// overrides https://slack.com/api for local fakes (dev, loopback).
	Slack struct {
		Enabled                 bool
		SigningSecret, BotToken string
		Endpoint                string
		ReplayWindow            time.Duration
	}
	// Jira is Jira intake and optional status tracking (workstream B).
	// WebhookSecret authenticates webhooks in the API; APIToken is worker only.
	Jira struct {
		Enabled                                              bool
		WebhookSecret, BaseURL, APIUser, APIToken            string
		CatalogField, DurationField, ReasonField, ProjectKey string
		StatusTracking                                       bool
	}
}

func defaults() Config {
	var c Config
	c.Env = EnvProduction
	c.HTTPAddr, c.MetricsAddr, c.LogLevel = ":8080", ":9090", slog.LevelInfo
	c.ShutdownTimeout = 10 * time.Second
	c.OIDC.Mode = OIDCModeDex
	c.Auth.AllowedConnectors = []string{"google"}
	c.Auth.GroupCacheTTL, c.Auth.GroupStaleGrace = 5*time.Minute, time.Hour
	c.Directory.Mode = "google"
	c.Session.IdleTTL, c.Session.AbsoluteTTL = 30*time.Minute, 12*time.Hour
	c.Guard.EvidenceTTL = guard.MaxEvidenceTTL
	c.Policy.EvalTimeout, c.Policy.MaxRoleAge, c.Policy.DefaultRequestDuration = time.Second, 5*time.Minute, 6*time.Hour
	c.Jobs.Grace, c.Jobs.ReconcileEvery, c.Jobs.OverdueEvery = 5*time.Minute, time.Minute, 30*time.Second
	c.Jobs.JobTimeout, c.Jobs.RescueAfter, c.Jobs.VerifyTimeout = time.Minute, 2*time.Minute, 5*time.Minute
	c.Jobs.DiscardedRetention, c.Jobs.MaxWorkers = 30*24*time.Hour, 10
	c.Jobs.InviteTTL = 24 * time.Hour
	c.Outbox.PollEvery, c.Outbox.Lease, c.Outbox.MaxAttempts = time.Second, 30*time.Second, 10
	c.Providers.Mode = ProvidersMock
	c.RateLimit.WritesPerActorPerMinute = 30
	c.Approval.Timeout, c.Approval.ReminderEvery = 24*time.Hour, 4*time.Hour
	c.Emergency.MaxPerDay = 3
	c.Slack.ReplayWindow = 5 * time.Minute
	return c
}

// Load reads LEASEGATE_* through getenv, applies defaults and validates.
// Errors name the variable, never its value.
func Load(getenv func(string) string) (Config, error) {
	c := defaults()
	var errs []error
	load(reflect.ValueOf(&c).Elem(), "LEASEGATE", getenv, &errs)
	c.applyOIDCMode(getenv)
	if c.Env == EnvDev && c.Session.AuditPseudonymKey == "" {
		c.Session.AuditPseudonymKey = rand.Text() + rand.Text() // 2 x 26 base32 chars
		slog.Warn("config: LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY unset; using a per-process dev key, denial pseudonyms will not correlate across restarts")
	}
	errs = append(errs, c.validate()...)
	errs = append(errs, c.ValidateChannels(getenv))
	if err := errors.Join(errs...); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

var (
	durationType = reflect.TypeFor[time.Duration]()
	levelType    = reflect.TypeFor[slog.Level]()
	urlType      = reflect.TypeFor[*url.URL]()
)

func load(v reflect.Value, prefix string, getenv func(string) string, errs *[]error) {
	for i := range v.NumField() {
		f, name := v.Field(i), prefix+"_"+snake(v.Type().Field(i).Name)
		if f.Kind() == reflect.Struct {
			load(f, name, getenv, errs)
			continue
		}
		raw, err := lookup(name, getenv)
		if err != nil {
			*errs = append(*errs, err)
			continue
		}
		if raw == "" {
			continue
		}
		if err := set(f, raw); err != nil {
			*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		}
	}
}

func lookup(name string, getenv func(string) string) (string, error) {
	raw, file := getenv(name), getenv(name+"_FILE")
	switch {
	case file == "":
		return strings.TrimSpace(raw), nil
	case raw != "":
		return "", fmt.Errorf("%s and %s_FILE are both set", name, name)
	}
	b, err := os.ReadFile(file) //nolint:gosec // G304: path comes from the operator's environment by design
	if err != nil {
		return "", fmt.Errorf("%s_FILE: cannot read file", name)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

var errInvalid = errors.New("invalid value")

func set(f reflect.Value, raw string) error {
	switch f.Type() {
	case durationType:
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return fmt.Errorf("%w: positive duration required", errInvalid)
		}
		f.SetInt(int64(d))
		return nil
	case levelType:
		var l slog.Level
		if l.UnmarshalText([]byte(raw)) != nil {
			return fmt.Errorf("%w: debug|info|warn|error", errInvalid)
		}
		f.Set(reflect.ValueOf(l))
		return nil
	case urlType:
		u, err := url.Parse(raw)
		if err != nil {
			return errInvalid
		}
		f.Set(reflect.ValueOf(u))
		return nil
	}
	switch f.Kind() {
	case reflect.String:
		f.SetString(raw)
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("%w: true|false", errInvalid)
		}
		f.SetBool(b)
	case reflect.Int:
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return fmt.Errorf("%w: positive integer required", errInvalid)
		}
		f.SetInt(int64(n))
	case reflect.Slice:
		var out []string
		for s := range strings.SplitSeq(raw, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		f.Set(reflect.ValueOf(out))
	default:
		return fmt.Errorf("unsupported field kind %s", f.Kind())
	}
	return nil
}

// snake converts a Go field name to UPPER_SNAKE (HTTPAddr -> HTTP_ADDR).
func snake(s string) string {
	r := []rune(s)
	var b strings.Builder
	for i, c := range r {
		if i > 0 && unicode.IsUpper(c) && (unicode.IsLower(r[i-1]) || (i+1 < len(r) && unicode.IsLower(r[i+1]))) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToUpper(c))
	}
	return b.String()
}

func (c Config) validate() []error {
	var errs []error
	bad := func(name, msg string) { errs = append(errs, fmt.Errorf("LEASEGATE_%s: %s", name, msg)) }
	prod := c.Env == EnvProduction
	if c.Env != EnvDev && c.Env != EnvStaging && !prod {
		bad("ENV", "must be dev, staging or production")
	}
	if c.DatabaseURL == "" {
		bad("DATABASE_URL", "required")
	}
	if r := c.DatabaseAppRole; r != "" && (!roleRe.MatchString(r) || strings.HasPrefix(r, "pg_")) {
		bad("DATABASE_APP_ROLE", "lowercase SQL identifier ([a-z_][a-z0-9_]{0,62}, not pg_*) required")
	}
	switch u := c.PublicURL; {
	case u == nil || !u.IsAbs() || u.Host == "":
		bad("PUBLIC_URL", "absolute URL required")
	case (prod || c.Env == EnvStaging) && u.Scheme != "https":
		bad("PUBLIC_URL", "https required outside dev")
	}
	if c.Guard.EvidenceTTL > guard.MaxEvidenceTTL {
		bad("GUARD_EVIDENCE_TTL", fmt.Sprintf("must not exceed %v (raise only by ADR)", guard.MaxEvidenceTTL))
	}
	if c.Jobs.JobTimeout >= c.Jobs.RescueAfter {
		bad("JOBS_JOB_TIMEOUT", "must be below LEASEGATE_JOBS_RESCUE_AFTER")
	}
	if c.Jobs.DiscoveryBudget >= c.Jobs.JobTimeout { // unset (0) passes: the worker derives it from JobTimeout
		bad("JOBS_DISCOVERY_BUDGET", "must be below LEASEGATE_JOBS_JOB_TIMEOUT")
	}
	if c.ShutdownTimeout <= 0 {
		bad("SHUTDOWN_TIMEOUT", "must be positive")
	}
	if c.Jobs.InviteTTL > 30*24*time.Hour {
		bad("JOBS_INVITE_TTL", "must not exceed 720h (30 days)")
	}
	if c.Session.AbsoluteTTL < c.Session.IdleTTL {
		bad("SESSION_ABSOLUTE_TTL", "must not be below LEASEGATE_SESSION_IDLE_TTL")
	}
	switch {
	case c.Providers.Mode != ProvidersMock && c.Providers.Mode != ProvidersFake && c.Providers.Mode != ProvidersNone:
		bad("PROVIDERS_MODE", `must be "mock", "fake" or "none"`)
	case prod && c.Providers.Mode == ProvidersMock:
		bad("PROVIDERS_MODE", "mock provider is not allowed in production")
	case c.Env != EnvDev && c.Providers.Mode == ProvidersFake:
		bad("PROVIDERS_MODE", "fake providers are dev only")
	}
	errs = append(errs, c.validateAWS()...)
	errs = append(errs, c.validateEKS()...)
	errs = append(errs, c.validateGithubApp()...)
	errs = append(errs, c.validateGithubLink()...)
	errs = append(errs, c.validatePhase5()...)
	errs = append(errs, c.validateOIDC()...)
	switch c.Directory.Mode {
	case "google":
	case "static":
		if prod {
			bad("DIRECTORY_MODE", "static directory is dev-only")
		}
		if c.Directory.StaticFile == "" {
			bad("DIRECTORY_STATIC_FILE", "required for static directory")
		}
	case "none":
		if a := c.Auth; len(a.AllowedGroups)+len(a.AdminGroups)+len(a.ApproverGroups)+len(a.AuditorGroups) > 0 {
			bad("DIRECTORY_MODE", "none cannot verify group membership: unset LEASEGATE_AUTH_{ALLOWED,ADMIN,APPROVER,AUDITOR}_GROUPS or use google")
		}
	default:
		bad("DIRECTORY_MODE", "must be google, static or none")
	}
	if len(c.Auth.RequesterDomains) > 0 {
		if !c.OIDC.RequireHostedDomain {
			bad("AUTH_REQUESTER_DOMAINS", "matches only the signed hd claim: set LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN=true")
		}
		for _, d := range c.Auth.RequesterDomains {
			if !slices.ContainsFunc(c.Auth.AllowedDomains, func(a string) bool { return strings.EqualFold(a, d) }) {
				bad("AUTH_REQUESTER_DOMAINS", fmt.Sprintf("%q is not in LEASEGATE_AUTH_ALLOWED_DOMAINS", d))
			}
		}
	}
	if c.Auth.AllowAnyDomainUser && len(c.Auth.AllowedDomains) == 0 {
		bad("AUTH_ALLOWED_DOMAINS", "required with LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER")
	}
	if len(c.Session.AuditPseudonymKey) < minPseudonymKey {
		bad("SESSION_AUDIT_PSEUDONYM_KEY", fmt.Sprintf("required, at least %d bytes", minPseudonymKey))
	}
	if c.Session.InsecureDevCookies && (c.Env != EnvDev || !loopback(c.PublicURL)) {
		bad("SESSION_INSECURE_DEV_COOKIES", "allowed only with LEASEGATE_ENV=dev and a loopback public URL")
	}
	return errs
}

// roleRe is an unquoted PostgreSQL identifier that needs no quoting (lowercase, <= NAMEDATALEN-1 bytes).
var roleRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

var accountRe = regexp.MustCompile(`^[0-9]{12}$`)

func (c Config) validateAWS() []error {
	a := c.Providers.AWS
	var errs []error
	bad := func(name, msg string) { errs = append(errs, fmt.Errorf("LEASEGATE_PROVIDERS_AWS_%s: %s", name, msg)) }
	if a.AllowCustomEndpoint && c.Env != EnvDev {
		bad("ALLOW_CUSTOM_ENDPOINT", "dev only (LocalStack smoke tests)")
	}
	if a.Endpoint != "" {
		u, err := url.Parse(a.Endpoint)
		switch {
		case !a.AllowCustomEndpoint:
			bad("ENDPOINT", "requires LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT=true")
		case err != nil || !loopback(u):
			bad("ENDPOINT", "must be a loopback URL")
		}
	}
	if !a.Enabled {
		return errs
	}
	if !accountRe.MatchString(a.AccountID) {
		bad("ACCOUNT_ID", "12-digit AWS account ID required")
	}
	if a.Region == "" {
		bad("REGION", "required")
	}
	return errs
}

var regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

func (c Config) validateEKS() []error {
	k := c.Providers.EKS
	var errs []error
	bad := func(name, msg string) { errs = append(errs, fmt.Errorf("LEASEGATE_PROVIDERS_EKS_%s: %s", name, msg)) }
	if k.Endpoint != "" {
		u, err := url.Parse(k.Endpoint)
		switch {
		case !c.Providers.AWS.AllowCustomEndpoint:
			bad("ENDPOINT", "requires LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT=true")
		case err != nil || !loopback(u):
			bad("ENDPOINT", "must be a loopback URL")
		}
	}
	if !k.Enabled {
		return errs
	}
	if !accountRe.MatchString(k.AccountID) {
		bad("ACCOUNT_ID", "12-digit AWS account ID required")
	}
	if len(k.Regions) == 0 {
		bad("REGIONS", "at least one region required")
	}
	for _, r := range k.Regions {
		if !regionRe.MatchString(r) {
			bad("REGIONS", fmt.Sprintf("invalid region %q", r))
		}
	}
	return errs
}

func loopback(u *url.URL) bool {
	if u == nil {
		return false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}
