package config_test

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/config"
)

func env(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func dev() map[string]string {
	return map[string]string{
		"LEASEGATE_ENV":          "dev",
		"LEASEGATE_DATABASE_URL": "postgres://lg@127.0.0.1/lg",
		"LEASEGATE_PUBLIC_URL":   "http://127.0.0.1:8080",
	}
}

func TestDefaults(t *testing.T) {
	c, err := config.Load(env(dev()))
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"Env", c.Env, "dev"},
		{"HTTPAddr", c.HTTPAddr, ":8080"},
		{"ShutdownTimeout", c.ShutdownTimeout, 10 * time.Second},
		{"LogLevel", c.LogLevel, slog.LevelInfo},
		{"DefaultRequestDuration", c.Policy.DefaultRequestDuration, 6 * time.Hour},
		{"Grace", c.Jobs.Grace, 5 * time.Minute},
		{"OverdueEvery", c.Jobs.OverdueEvery, 30 * time.Second},
		{"JobTimeout", c.Jobs.JobTimeout, time.Minute},
		{"DiscoveryBudget", c.Jobs.DiscoveryBudget, time.Duration(0)}, // the worker derives 2/3 of JobTimeout
		{"InviteTTL", c.Jobs.InviteTTL, 24 * time.Hour},
		{"RescueAfter", c.Jobs.RescueAfter, 2 * time.Minute},
		{"DiscardedRetention", c.Jobs.DiscardedRetention, 30 * 24 * time.Hour},
		{"IdleTTL", c.Session.IdleTTL, 30 * time.Minute},
		{"AbsoluteTTL", c.Session.AbsoluteTTL, 12 * time.Hour},
		{"EvidenceTTL", c.Guard.EvidenceTTL, 24 * time.Hour},
		{"MaxRoleAge", c.Policy.MaxRoleAge, 5 * time.Minute},
		{"Providers.Mode", c.Providers.Mode, "mock"},
		{"Directory.Mode", c.Directory.Mode, "google"},
		{"InsecureDevCookies", c.Session.InsecureDevCookies, false},
		{"AllowAnyDomainUser", c.Auth.AllowAnyDomainUser, false},
		{"PublicURL", c.PublicURL.String(), "http://127.0.0.1:8080"},
	}
	for _, x := range checks {
		if x.got != x.want {
			t.Errorf("%s = %v, want %v", x.name, x.got, x.want)
		}
	}
	if c.Jobs.JobTimeout >= c.Jobs.RescueAfter {
		t.Error("JobTimeout must be below RescueAfter")
	}
}

func TestParsing(t *testing.T) {
	e := dev()
	e["LEASEGATE_AUTH_ADMIN_GROUPS"] = " admins@example.com , ops@example.com,,"
	e["LEASEGATE_JOBS_GRACE"] = "90s"
	e["LEASEGATE_JOBS_MAX_WORKERS"] = "3"
	e["LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER"] = "true"
	e["LEASEGATE_AUTH_ALLOWED_DOMAINS"] = "example.com"
	e["LEASEGATE_LOG_LEVEL"] = "debug"
	e["LEASEGATE_OIDC_CLIENT_ID"] = "leasegate"
	e["LEASEGATE_RATE_LIMIT_WRITES_PER_ACTOR_PER_MINUTE"] = "7"
	c, err := config.Load(env(e))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Auth.AdminGroups, []string{"admins@example.com", "ops@example.com"}) || c.Jobs.Grace != 90*time.Second ||
		c.Jobs.MaxWorkers != 3 || !c.Auth.AllowAnyDomainUser || c.LogLevel != slog.LevelDebug || c.OIDC.ClientID != "leasegate" ||
		c.RateLimit.WritesPerActorPerMinute != 7 {
		t.Errorf("parsed %+v", c)
	}
}

func TestFileSecrets(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "secret")
	if err := os.WriteFile(f, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := dev()
	e["LEASEGATE_OIDC_CLIENT_SECRET_FILE"] = f
	delete(e, "LEASEGATE_DATABASE_URL")
	e["LEASEGATE_DATABASE_URL_FILE"] = f
	c, err := config.Load(env(e))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.ClientSecret != "s3cr3t" || c.DatabaseURL != "s3cr3t" {
		t.Errorf("file secrets %q %q", c.OIDC.ClientSecret, c.DatabaseURL)
	}
	e["LEASEGATE_OIDC_CLIENT_SECRET"] = "inline"
	if _, err := config.Load(env(e)); err == nil || !strings.Contains(err.Error(), "LEASEGATE_OIDC_CLIENT_SECRET") {
		t.Errorf("value and _FILE both set: %v", err)
	}
	delete(e, "LEASEGATE_OIDC_CLIENT_SECRET")
	e["LEASEGATE_OIDC_CLIENT_SECRET_FILE"] = filepath.Join(dir, "missing")
	if _, err := config.Load(env(e)); err == nil {
		t.Error("missing secret file accepted")
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]struct {
		set  map[string]string
		want string
	}{
		"bad duration":          {map[string]string{"LEASEGATE_JOBS_GRACE": "soon"}, "LEASEGATE_JOBS_GRACE"},
		"negative duration":     {map[string]string{"LEASEGATE_SESSION_IDLE_TTL": "-1m"}, "LEASEGATE_SESSION_IDLE_TTL"},
		"zero duration":         {map[string]string{"LEASEGATE_JOBS_OVERDUE_EVERY": "0s"}, "LEASEGATE_JOBS_OVERDUE_EVERY"},
		"bad int":               {map[string]string{"LEASEGATE_JOBS_MAX_WORKERS": "many"}, "LEASEGATE_JOBS_MAX_WORKERS"},
		"bad bool":              {map[string]string{"LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER": "yes please"}, "LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER"},
		"bad level":             {map[string]string{"LEASEGATE_LOG_LEVEL": "loud"}, "LEASEGATE_LOG_LEVEL"},
		"bad env":               {map[string]string{"LEASEGATE_ENV": "qa"}, "LEASEGATE_ENV"},
		"no database":           {map[string]string{"LEASEGATE_DATABASE_URL": ""}, "LEASEGATE_DATABASE_URL"},
		"app role injection":    {map[string]string{"LEASEGATE_DATABASE_APP_ROLE": `x"; DROP TABLE y; --`}, "LEASEGATE_DATABASE_APP_ROLE"},
		"app role uppercase":    {map[string]string{"LEASEGATE_DATABASE_APP_ROLE": "LeaseGate"}, "LEASEGATE_DATABASE_APP_ROLE"},
		"app role too long":     {map[string]string{"LEASEGATE_DATABASE_APP_ROLE": strings.Repeat("a", 64)}, "LEASEGATE_DATABASE_APP_ROLE"},
		"app role reserved":     {map[string]string{"LEASEGATE_DATABASE_APP_ROLE": "pg_monitor"}, "LEASEGATE_DATABASE_APP_ROLE"},
		"bad allow owner role":  {map[string]string{"LEASEGATE_DATABASE_ALLOW_OWNER_ROLE": "maybe"}, "LEASEGATE_DATABASE_ALLOW_OWNER_ROLE"},
		"relative public url":   {map[string]string{"LEASEGATE_PUBLIC_URL": "/x"}, "LEASEGATE_PUBLIC_URL"},
		"evidence ttl > 24h":    {map[string]string{"LEASEGATE_GUARD_EVIDENCE_TTL": "25h"}, "LEASEGATE_GUARD_EVIDENCE_TTL"},
		"job timeout >= rescue": {map[string]string{"LEASEGATE_JOBS_JOB_TIMEOUT": "2m"}, "LEASEGATE_JOBS_JOB_TIMEOUT"},
		"budget >= job timeout": {map[string]string{"LEASEGATE_JOBS_DISCOVERY_BUDGET": "1m"}, "LEASEGATE_JOBS_DISCOVERY_BUDGET"},
		"shutdown timeout zero": {map[string]string{"LEASEGATE_SHUTDOWN_TIMEOUT": "0s"}, "LEASEGATE_SHUTDOWN_TIMEOUT"},
		"invite ttl zero":       {map[string]string{"LEASEGATE_JOBS_INVITE_TTL": "0s"}, "LEASEGATE_JOBS_INVITE_TTL"},
		"invite ttl > 30d":      {map[string]string{"LEASEGATE_JOBS_INVITE_TTL": "721h"}, "LEASEGATE_JOBS_INVITE_TTL"},
		"absolute < idle":       {map[string]string{"LEASEGATE_SESSION_ABSOLUTE_TTL": "10m"}, "LEASEGATE_SESSION_ABSOLUTE_TTL"},
		"unknown provider":      {map[string]string{"LEASEGATE_PROVIDERS_MODE": "aws"}, "LEASEGATE_PROVIDERS_MODE"},
		"unknown directory":     {map[string]string{"LEASEGATE_DIRECTORY_MODE": "ldap"}, "LEASEGATE_DIRECTORY_MODE"},
		"static dir no file":    {map[string]string{"LEASEGATE_DIRECTORY_MODE": "static"}, "LEASEGATE_DIRECTORY_STATIC_FILE"},
		"any domain no domain":  {map[string]string{"LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER": "true"}, "LEASEGATE_AUTH_ALLOWED_DOMAINS"},
		"insecure cookies off loopback": {map[string]string{"LEASEGATE_SESSION_INSECURE_DEV_COOKIES": "true",
			"LEASEGATE_PUBLIC_URL": "http://leasegate.example.com"}, "LEASEGATE_SESSION_INSECURE_DEV_COOKIES"},
		"zero rate limit": {map[string]string{"LEASEGATE_RATE_LIMIT_WRITES_PER_ACTOR_PER_MINUTE": "0"}, "LEASEGATE_RATE_LIMIT_WRITES_PER_ACTOR_PER_MINUTE"},
	}
	for name, c := range cases {
		e := dev()
		for k, v := range c.set {
			e[k] = v
		}
		_, err := config.Load(env(e))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want mention of %s", name, err, c.want)
		}
	}
	e := dev()
	e["LEASEGATE_SESSION_INSECURE_DEV_COOKIES"] = "true"
	if _, err := config.Load(env(e)); err != nil {
		t.Errorf("insecure cookies on dev loopback: %v", err)
	}
}

func TestDatabaseRoles(t *testing.T) {
	c, err := config.Load(env(dev()))
	if err != nil || c.DatabaseAppRole != "" || c.DatabaseAllowOwnerRole {
		t.Fatalf("defaults: %q %v %v", c.DatabaseAppRole, c.DatabaseAllowOwnerRole, err)
	}
	e := dev()
	e["LEASEGATE_DATABASE_APP_ROLE"] = "leasegate_app"
	e["LEASEGATE_DATABASE_ALLOW_OWNER_ROLE"] = "true"
	if c, err = config.Load(env(e)); err != nil || c.DatabaseAppRole != "leasegate_app" || !c.DatabaseAllowOwnerRole {
		t.Fatalf("set: %q %v %v", c.DatabaseAppRole, c.DatabaseAllowOwnerRole, err)
	}
}

// TestProductionRejectsDevKnobs: Phase 1 cannot start in production by construction.
func TestProductionRejectsDevKnobs(t *testing.T) {
	e := map[string]string{
		"LEASEGATE_ENV":                          "production",
		"LEASEGATE_DATABASE_URL":                 "postgres://lg@db/lg",
		"LEASEGATE_PUBLIC_URL":                   "http://leasegate.example.com",
		"LEASEGATE_SESSION_INSECURE_DEV_COOKIES": "true",
		"LEASEGATE_DIRECTORY_MODE":               "static",
		"LEASEGATE_DIRECTORY_STATIC_FILE":        "/groups.json",
	}
	_, err := config.Load(env(e))
	if err == nil {
		t.Fatal("production config with dev knobs accepted")
	}
	for _, want := range []string{"LEASEGATE_PROVIDERS_MODE", "LEASEGATE_SESSION_INSECURE_DEV_COOKIES", "LEASEGATE_DIRECTORY_MODE", "LEASEGATE_PUBLIC_URL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("production error lacks %s: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "postgres://") {
		t.Errorf("error leaks the database URL: %v", err)
	}
	if _, err := config.Load(env(map[string]string{})); err == nil {
		t.Error("empty environment accepted (default env must be production)")
	}
}

// The denial-audit pseudonym key is required in production (>= 32 bytes) and
// generated per process in dev; errors never echo it.
func TestAuditPseudonymKey(t *testing.T) {
	const k = "0123456789abcdef0123456789abcdef"
	prod := map[string]string{"LEASEGATE_ENV": "production", "LEASEGATE_DATABASE_URL": "postgres://lg@db/lg",
		"LEASEGATE_PUBLIC_URL": "https://leasegate.example.com", "LEASEGATE_PROVIDERS_MODE": "mock"}
	_, err := config.Load(env(prod))
	if err == nil || !strings.Contains(err.Error(), "LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY") {
		t.Fatalf("production without key: %v", err)
	}
	prod["LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY"] = "short"
	_, err = config.Load(env(prod))
	if err == nil || !strings.Contains(err.Error(), "LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY") || strings.Contains(err.Error(), "short") {
		t.Fatalf("production with short key: %v", err)
	}
	e := dev()
	c1, err := config.Load(env(e))
	if err != nil || len(c1.Session.AuditPseudonymKey) < 32 {
		t.Fatalf("dev default key = %q, %v", c1.Session.AuditPseudonymKey, err)
	}
	c2, _ := config.Load(env(e))
	if c1.Session.AuditPseudonymKey == c2.Session.AuditPseudonymKey {
		t.Error("dev default key is not random per load")
	}
	e["LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY"] = k
	if c, err := config.Load(env(e)); err != nil || c.Session.AuditPseudonymKey != k {
		t.Errorf("explicit key = %q, %v", c.Session.AuditPseudonymKey, err)
	}
}

// The AWS provider: one account, explicit region; a custom endpoint is a
// dev-only, loopback-only LocalStack knob behind an explicit allow flag.
func TestAWSProvider(t *testing.T) {
	aws := func(kv map[string]string) map[string]string {
		e := dev()
		e["LEASEGATE_PROVIDERS_AWS_ENABLED"] = "true"
		e["LEASEGATE_PROVIDERS_AWS_ACCOUNT_ID"] = "111122223333"
		e["LEASEGATE_PROVIDERS_AWS_REGION"] = "us-east-1"
		for k, v := range kv {
			e[k] = v
		}
		return e
	}
	c, err := config.Load(env(aws(nil)))
	if err != nil || !c.Providers.AWS.Enabled || c.Providers.AWS.AccountID != "111122223333" || c.Providers.AWS.Region != "us-east-1" {
		t.Fatalf("%+v %v", c.Providers.AWS, err)
	}
	local := map[string]string{"LEASEGATE_PROVIDERS_AWS_ENDPOINT": "http://127.0.0.1:4566", "LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT": "true"}
	if c, err := config.Load(env(aws(local))); err != nil || c.Providers.AWS.Endpoint != "http://127.0.0.1:4566" {
		t.Fatalf("localstack endpoint: %v", err)
	}
	for name, kv := range map[string]map[string]string{
		"bad account":             {"LEASEGATE_PROVIDERS_AWS_ACCOUNT_ID": "1234"},
		"no region":               {"LEASEGATE_PROVIDERS_AWS_REGION": ""},
		"endpoint without allow":  {"LEASEGATE_PROVIDERS_AWS_ENDPOINT": "http://127.0.0.1:4566"},
		"non-loopback endpoint":   {"LEASEGATE_PROVIDERS_AWS_ENDPOINT": "https://iam.example.com", "LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT": "true"},
		"custom endpoint in prod": {"LEASEGATE_ENV": "production", "LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT": "true"},
	} {
		if _, err := config.Load(env(aws(kv))); err == nil || !strings.Contains(err.Error(), "LEASEGATE_PROVIDERS_AWS_") {
			t.Errorf("%s: %v, want a LEASEGATE_PROVIDERS_AWS_* error", name, err)
		}
	}
	// Production runs with the mock disabled (mode none) and AWS enabled.
	prod := aws(map[string]string{"LEASEGATE_ENV": "production", "LEASEGATE_PUBLIC_URL": "https://leasegate.example.com",
		"LEASEGATE_PROVIDERS_MODE": "none", "LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY": strings.Repeat("k", 32)})
	if _, err := config.Load(env(prod)); err != nil {
		t.Fatalf("production with AWS: %v", err)
	}
}

// The EKS provider: one account, explicit regions; the endpoint knob shares
// the AWS dev-only, loopback-only allow flag.
func TestEKSProvider(t *testing.T) {
	eksEnv := func(kv map[string]string) map[string]string {
		e := dev()
		e["LEASEGATE_PROVIDERS_EKS_ENABLED"] = "true"
		e["LEASEGATE_PROVIDERS_EKS_ACCOUNT_ID"] = "111122223333"
		e["LEASEGATE_PROVIDERS_EKS_REGIONS"] = "us-east-1,eu-west-1"
		for k, v := range kv {
			e[k] = v
		}
		return e
	}
	c, err := config.Load(env(eksEnv(nil)))
	if err != nil || !c.Providers.EKS.Enabled || len(c.Providers.EKS.Regions) != 2 || c.Providers.EKS.Regions[1] != "eu-west-1" {
		t.Fatalf("%+v %v", c.Providers.EKS, err)
	}
	local := map[string]string{"LEASEGATE_PROVIDERS_EKS_ENDPOINT": "http://127.0.0.1:4566", "LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT": "true"}
	if c, err := config.Load(env(eksEnv(local))); err != nil || c.Providers.EKS.Endpoint != "http://127.0.0.1:4566" {
		t.Fatalf("local endpoint: %v", err)
	}
	for name, kv := range map[string]map[string]string{
		"bad account":            {"LEASEGATE_PROVIDERS_EKS_ACCOUNT_ID": "1234"},
		"no regions":             {"LEASEGATE_PROVIDERS_EKS_REGIONS": ""},
		"bad region":             {"LEASEGATE_PROVIDERS_EKS_REGIONS": "us-east-1,Mars"},
		"endpoint without allow": {"LEASEGATE_PROVIDERS_EKS_ENDPOINT": "http://127.0.0.1:4566"},
		"non-loopback endpoint": {"LEASEGATE_PROVIDERS_EKS_ENDPOINT": "https://eks.example.com",
			"LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT": "true"},
	} {
		if _, err := config.Load(env(eksEnv(kv))); err == nil || !strings.Contains(err.Error(), "LEASEGATE_PROVIDERS_EKS_") {
			t.Errorf("%s: %v, want a LEASEGATE_PROVIDERS_EKS_* error", name, err)
		}
	}
}

// TestStagingEnv: staging (ADR-0021) is production-shaped (https, required pseudonym key, Secure cookies) but
// allows the mock provider and the static directory so kind/CI can run end to end without real providers.
func TestStagingEnv(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"LEASEGATE_ENV":                         "staging",
			"LEASEGATE_DATABASE_URL":                "postgres://lg@db/lg",
			"LEASEGATE_PUBLIC_URL":                  "https://leasegate.test",
			"LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY": "0123456789abcdef0123456789abcdef",
			"LEASEGATE_DIRECTORY_MODE":              "static",
			"LEASEGATE_DIRECTORY_STATIC_FILE":       "/groups.json",
		}
	}
	c, err := config.Load(env(base()))
	if err != nil {
		t.Fatalf("staging with mock + static directory: %v", err)
	}
	if c.Env != config.EnvStaging || c.Providers.Mode != "mock" {
		t.Errorf("env %q mode %q", c.Env, c.Providers.Mode)
	}
	for name, kv := range map[string][2]string{
		"LEASEGATE_PUBLIC_URL":                   {"LEASEGATE_PUBLIC_URL", "http://leasegate.test"},
		"LEASEGATE_SESSION_INSECURE_DEV_COOKIES": {"LEASEGATE_SESSION_INSECURE_DEV_COOKIES", "true"},
		"LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY":  {"LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY", ""},
	} {
		e := base()
		e[kv[0]] = kv[1]
		if _, err := config.Load(env(e)); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("staging accepted bad %s: %v", name, err)
		}
	}
	e := base()
	e["LEASEGATE_ENV"] = "prod"
	if _, err := config.Load(env(e)); err == nil || !strings.Contains(err.Error(), "LEASEGATE_ENV") {
		t.Errorf("unknown env accepted: %v", err)
	}
	// Production with https and a key still refuses the mock provider and the static directory.
	e = base()
	e["LEASEGATE_ENV"] = "production"
	_, err = config.Load(env(e))
	for _, want := range []string{"LEASEGATE_PROVIDERS_MODE", "LEASEGATE_DIRECTORY_MODE"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("production error lacks %s: %v", want, err)
		}
	}
}

// TestFakeProvidersMode: the in-process provider fakes (make dev) run only with LEASEGATE_ENV=dev.
func TestFakeProvidersMode(t *testing.T) {
	e := dev()
	e["LEASEGATE_PROVIDERS_MODE"] = "fake"
	c, err := config.Load(env(e))
	if err != nil || c.Providers.Mode != config.ProvidersFake {
		t.Fatalf("dev fake: mode %q err %v", c.Providers.Mode, err)
	}
	for _, envName := range []string{"staging", "production"} {
		e := map[string]string{"LEASEGATE_ENV": envName, "LEASEGATE_DATABASE_URL": "postgres://lg@db/lg",
			"LEASEGATE_PUBLIC_URL": "https://leasegate.test", "LEASEGATE_PROVIDERS_MODE": "fake",
			"LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY": "0123456789abcdef0123456789abcdef"}
		if _, err := config.Load(env(e)); err == nil || !strings.Contains(err.Error(), "LEASEGATE_PROVIDERS_MODE") {
			t.Errorf("%s accepted fake providers: %v", envName, err)
		}
	}
	e["LEASEGATE_PROVIDERS_MODE"] = "real"
	if _, err := config.Load(env(e)); err == nil || !strings.Contains(err.Error(), "LEASEGATE_PROVIDERS_MODE") {
		t.Errorf("unknown mode accepted: %v", err)
	}
}

func TestScopesFile(t *testing.T) {
	e := dev()
	e["LEASEGATE_SCOPES_FILE"] = "/etc/leasegate/scopes.yaml"
	c, err := config.Load(env(e))
	if err != nil || c.ScopesFile != "/etc/leasegate/scopes.yaml" {
		t.Fatalf("%q %v", c.ScopesFile, err)
	}
}

func TestPolicyDataFile(t *testing.T) {
	e := dev()
	e["LEASEGATE_POLICY_DATA_FILE"] = "/etc/leasegate/policy-data/policy-data.yaml"
	c, err := config.Load(env(e))
	if err != nil || c.Policy.DataFile != "/etc/leasegate/policy-data/policy-data.yaml" {
		t.Fatalf("%q %v", c.Policy.DataFile, err)
	}
}

func TestRequesterDomainsAndDirectoryNone(t *testing.T) {
	rejects := map[string]struct {
		set  map[string]string
		want string
	}{
		"requester domain not in allowed": {map[string]string{"LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN": "true",
			"LEASEGATE_AUTH_ALLOWED_DOMAINS": "example.com", "LEASEGATE_AUTH_REQUESTER_DOMAINS": "acme.com"}, "LEASEGATE_AUTH_REQUESTER_DOMAINS"},
		"requester domains without hd check": {map[string]string{"LEASEGATE_AUTH_ALLOWED_DOMAINS": "example.com",
			"LEASEGATE_AUTH_REQUESTER_DOMAINS": "example.com"}, "LEASEGATE_AUTH_REQUESTER_DOMAINS"},
		"directory none with admin groups":     {map[string]string{"LEASEGATE_DIRECTORY_MODE": "none", "LEASEGATE_AUTH_ADMIN_GROUPS": "admins@example.com"}, "LEASEGATE_DIRECTORY_MODE"},
		"directory none with requester groups": {map[string]string{"LEASEGATE_DIRECTORY_MODE": "none", "LEASEGATE_AUTH_ALLOWED_GROUPS": "eng@example.com"}, "LEASEGATE_DIRECTORY_MODE"},
		"directory none with approver groups":  {map[string]string{"LEASEGATE_DIRECTORY_MODE": "none", "LEASEGATE_AUTH_APPROVER_GROUPS": "a@example.com"}, "LEASEGATE_DIRECTORY_MODE"},
		"directory none with auditor groups":   {map[string]string{"LEASEGATE_DIRECTORY_MODE": "none", "LEASEGATE_AUTH_AUDITOR_GROUPS": "a@example.com"}, "LEASEGATE_DIRECTORY_MODE"},
	}
	for name, c := range rejects {
		e := dev()
		for k, v := range c.set {
			e[k] = v
		}
		if _, err := config.Load(env(e)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want mention of %s", name, err, c.want)
		}
	}
	e := dev()
	e["LEASEGATE_DIRECTORY_MODE"] = "none"
	e["LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN"] = "true"
	e["LEASEGATE_AUTH_ALLOWED_DOMAINS"] = "example.com,acme.com"
	e["LEASEGATE_AUTH_REQUESTER_DOMAINS"] = "Example.com"
	e["LEASEGATE_AUTH_ADMIN_USERS"] = "root@example.com"
	c, err := config.Load(env(e))
	if err != nil {
		t.Fatalf("directory none without group rules + requester domains: %v", err)
	}
	if c.Directory.Mode != "none" || len(c.Auth.RequesterDomains) != 1 {
		t.Fatalf("got %+v %+v", c.Directory, c.Auth.RequesterDomains)
	}
}
