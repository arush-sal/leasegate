package api_test

import (
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/httpserver"
)

type openAPIDoc struct {
	Security []map[string][]string                  `yaml:"security"`
	Paths    map[string]map[string]openAPIOperation `yaml:"paths"`
}

type openAPIOperation struct {
	OperationID string                 `yaml:"operationId"`
	Tags        []string               `yaml:"tags"`
	Security    *[]map[string][]string `yaml:"security"`
	Responses   map[string]any         `yaml:"responses"`
	RequestBody map[string]any         `yaml:"requestBody"`
	Parameters  []map[string]any       `yaml:"parameters"`
}

type specOp struct {
	method, path string
	public       bool
	integration  bool // tag integrations: signature-authenticated, no session or CSRF
	op           openAPIOperation
}

func loadSpec(t *testing.T) []specOp {
	t.Helper()
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc openAPIDoc
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Security) == 0 {
		t.Fatal("spec has no top-level security requirement (deny by default)")
	}
	var ops []specOp
	for p, item := range doc.Paths {
		for m, op := range item {
			if m == "parameters" {
				continue
			}
			if op.OperationID == "" || len(op.Responses) == 0 {
				t.Errorf("%s %s: operationId and responses required", m, p)
			}
			ops = append(ops, specOp{strings.ToUpper(m), p, op.Security != nil && len(*op.Security) == 0,
				slices.Contains(op.Tags, "integrations"), op})
		}
	}
	return ops
}

// Every mux route is in the spec and vice versa; only the probes and /meta are public.
func TestOpenAPIContractMatchesRoutes(t *testing.T) {
	var mux []string
	for _, r := range api.Routes() {
		mux = append(mux, r.Method+" "+r.Pattern)
	}
	for _, r := range api.IntegrationRoutes() {
		mux = append(mux, r.Method+" "+r.Pattern)
	}
	mux = append(mux, httpserver.PublicRoutes()...)
	var spec, public []string
	for _, op := range loadSpec(t) {
		spec = append(spec, op.method+" "+op.path)
		if op.public {
			public = append(public, op.method+" "+op.path)
		}
	}
	slices.Sort(mux)
	slices.Sort(spec)
	slices.Sort(public)
	if !slices.Equal(mux, spec) {
		t.Fatalf("routes and spec differ:\nmux:  %v\nspec: %v", mux, spec)
	}
	pubRoutes := slices.Sorted(slices.Values(httpserver.PublicRoutes()))
	if !slices.Equal(public, pubRoutes) {
		t.Fatalf("public ops %v, want only %v", public, pubRoutes)
	}
}

func unitDeps(s *fakeSessions) api.Deps {
	return api.Deps{Sessions: s, Now: time.Now, WritesPerMinute: 1000, DefaultDuration: 6 * time.Hour}
}

func concrete(path string) string {
	return strings.ReplaceAll(path, "{id}", uuid.NewString())
}

// Every operation without `security: []` answers 401 without a session cookie.
func TestEveryAuthenticatedOperationRequiresSession(t *testing.T) {
	h := publicHandler(unitDeps(newFakeSessions()))
	anon := client{t: t, h: h}
	for _, op := range loadSpec(t) {
		r := anon.do(op.method, concrete(op.path), "{}", nil)
		switch {
		case op.public && r.Code != http.StatusOK:
			t.Errorf("%s %s public = %d", op.method, op.path, r.Code)
		case !op.public && (r.Code != http.StatusUnauthorized || r.errCode(t) != "NOT_AUTHORIZED"):
			t.Errorf("%s %s without cookie = %d %s, want 401 NOT_AUTHORIZED", op.method, op.path, r.Code, r.Body)
		}
	}
	// /metrics never sits on the public mux.
	if r := anon.get("/metrics"); r.Code != http.StatusNotFound {
		t.Errorf("/metrics on public mux = %d", r.Code)
	}
}

func principal(roles ...domain.Role) session.Principal {
	return session.Principal{IdentityID: uuid.New(), Issuer: "https://dex.test", Subject: "sub-" + uuid.NewString()[:8],
		Email: "u@example.com", Roles: roles, GroupsVerifiedAt: time.Now()}
}

func writeRoutes() []api.Route {
	var out []api.Route
	for _, r := range api.Routes() {
		if r.Method == http.MethodPost {
			out = append(out, r)
		}
	}
	return out
}

// CSRF: missing, wrong and cross-origin writes are refused before any handler work.
func TestCSRFRequiredOnEveryWrite(t *testing.T) {
	s := newFakeSessions()
	c := client{t: t, h: publicHandler(unitDeps(s)), cookie: s.add(principal(domain.RoleRequester, domain.RoleApprover, domain.RoleAdmin))}
	for _, rt := range writeRoutes() {
		p := concrete(rt.Pattern)
		for name, hdr := range map[string]map[string]string{
			"missing":        {"X-CSRF-Token": ""},
			"wrong":          {"X-CSRF-Token": "csrf-other"},
			"cross-origin":   {"Sec-Fetch-Site": "cross-site"},
			"foreign origin": {"Origin": "https://evil.example", "Sec-Fetch-Site": ""},
		} {
			if r := c.do(http.MethodPost, p, "{}", hdr); r.Code != http.StatusForbidden {
				t.Errorf("%s %s CSRF %s = %d %s, want 403", rt.Method, p, name, r.Code, r.Body)
			}
		}
	}
}

func TestWriteBounds(t *testing.T) {
	s := newFakeSessions()
	d := unitDeps(s)
	c := client{t: t, h: publicHandler(d), cookie: s.add(principal(domain.RoleRequester))}

	big := `{"reason":"` + strings.Repeat("x", api.MaxBodyBytes) + `"}`
	if r := c.post("/api/v1/requests", big); r.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize body = %d %s, want 413", r.Code, r.Body)
	}
	if r := c.do(http.MethodPost, "/api/v1/requests", "{}", map[string]string{"Idempotency-Key": ""}); r.Code != http.StatusBadRequest || r.errCode(t) != "INVALID_REQUEST" {
		t.Errorf("missing Idempotency-Key = %d %s, want 400", r.Code, r.Body)
	}
	if r := c.do(http.MethodPost, "/api/v1/requests", "{}", map[string]string{"Idempotency-Key": strings.Repeat("k", 300)}); r.Code != http.StatusBadRequest {
		t.Errorf("oversize Idempotency-Key = %d, want 400", r.Code)
	}
	// Correlation ID: a sane caller value is echoed, anything else is replaced.
	if r := c.do(http.MethodGet, "/api/v1/me", "", map[string]string{"X-Correlation-ID": "abc-123"}); r.Header.Get("X-Correlation-ID") != "abc-123" {
		t.Errorf("correlation id not echoed: %v", r.Header)
	}
	if r := c.do(http.MethodGet, "/api/v1/me", "", map[string]string{"X-Correlation-ID": "bad\x01id"}); r.Header.Get("X-Correlation-ID") == "" || strings.Contains(r.Header.Get("X-Correlation-ID"), "\x01") || strings.HasPrefix(r.Header.Get("X-Correlation-ID"), "bad") {
		t.Errorf("unsafe correlation id kept: %v", r.Header)
	}
}

func TestRateLimitPerActor(t *testing.T) {
	s := newFakeSessions()
	d := unitDeps(s)
	d.WritesPerMinute = 2
	h := publicHandler(d)
	a := client{t: t, h: h, cookie: s.add(principal(domain.RoleRequester))}
	b := client{t: t, h: h, cookie: s.add(principal(domain.RoleRequester))}
	// Invalid bodies are cheap writes that still consume the actor's budget.
	for range 2 {
		if r := a.post("/api/v1/requests", `{"nope":1}`); r.Code != http.StatusBadRequest {
			t.Fatalf("write within budget = %d %s", r.Code, r.Body)
		}
	}
	if r := a.post("/api/v1/requests", `{"nope":1}`); r.Code != http.StatusTooManyRequests || r.errCode(t) != "RATE_LIMITED" || r.Header.Get("Retry-After") == "" {
		t.Fatalf("over budget = %d %s %v, want 429 RATE_LIMITED with Retry-After", r.Code, r.Body, r.Header)
	}
	if r := b.post("/api/v1/requests", `{"nope":1}`); r.Code != http.StatusBadRequest {
		t.Fatalf("other actor limited too: %d", r.Code)
	}
	// Reads are not rate limited by the write budget.
	if r := a.get("/api/v1/me"); r.Code != http.StatusOK {
		t.Fatalf("read after write budget = %d", r.Code)
	}
}

// T-31: trusted fields cannot be smuggled in a body; unknown, miscased,
// duplicate and mistyped members are rejected before any store access.
func TestSmuggledClaimsRejected(t *testing.T) {
	s := newFakeSessions()
	c := client{t: t, h: publicHandler(unitDeps(s)), cookie: s.add(principal(domain.RoleRequester, domain.RoleAdmin, domain.RoleApprover))}
	good := `"provider":"mock","edge_key":"mock/s1/res/a/edge/u1","entitlement":{"kind":"k","permission":"read"},"reason":"r"`
	for path, bodies := range map[string][]string{
		"/api/v1/requests": {
			`{` + good + `,"actor":{"google_sub":"x","roles":["admin"]}}`,
			`{` + good + `,"ownership":{"terraform":"CONFIRMED_NON_TF"}}`,
			`{` + good + `,"resource_keys":["mock/s1/res/other"]}`,
			`{` + good + `,"requester_id":"` + uuid.NewString() + `"}`,
			`{` + good + `,"status":"APPROVED"}`,
			`{` + good + `,"Edge_Key":"k"}`,
			`{` + good + `,"edge_key":"other"}`,
			`{` + good + `,"duration_seconds":"60"}`,
			// IAM entitlement detail is for provider aws only.
			`{"provider":"mock","edge_key":"mock/s1/res/a/edge/u1","entitlement":{"kind":"k","permission":"read","iam":{"policy_document":"{}"}},"reason":"r"}`,
			`{` + good + `} {"x":1}`,
			`[]`,
		},
		"/api/v1/admin/emergency-grants": {
			`{` + good + `,"duration_seconds":600,"ownership":{"terraform":"CONFIRMED_NON_TF"}}`,
			`{` + good + `,"duration_seconds":600,"emergency":false}`,
		},
		"/api/v1/requests/" + uuid.NewString() + "/approve": {
			`{"version":1,"approver_id":"` + uuid.NewString() + `"}`,
			`{"version":1,"required_approvers":["group:x"]}`,
			`{"version":"1"}`,
		},
	} {
		for _, b := range bodies {
			if r := c.post(path, b); r.Code != http.StatusBadRequest || r.errCode(t) != "INVALID_REQUEST" {
				t.Errorf("POST %s %s = %d %s, want 400 INVALID_REQUEST", path, b, r.Code, r.Body)
			}
		}
	}
}

// Writes are gated by role before any work: an auditor never writes.
func TestRoleGates(t *testing.T) {
	s := newFakeSessions()
	h := publicHandler(unitDeps(s))
	auditor := client{t: t, h: h, cookie: s.add(principal(domain.RoleAuditor))}
	for _, rt := range writeRoutes() {
		if r := auditor.post(concrete(rt.Pattern), `{}`); r.Code != http.StatusForbidden || r.errCode(t) != "NOT_AUTHORIZED" {
			t.Errorf("auditor %s %s = %d %s, want 403", rt.Method, rt.Pattern, r.Code, r.Body)
		}
	}
	requester := client{t: t, h: h, cookie: s.add(principal(domain.RoleRequester))}
	for _, p := range []string{"/api/v1/admin/emergency-grants", "/api/v1/admin/grants/" + uuid.NewString() + "/revoke",
		"/api/v1/requests/" + uuid.NewString() + "/approve", "/api/v1/requests/" + uuid.NewString() + "/reject"} {
		if r := requester.post(p, `{}`); r.Code != http.StatusForbidden {
			t.Errorf("requester POST %s = %d, want 403", p, r.Code)
		}
	}
	if r := requester.get("/api/v1/audit"); r.Code != http.StatusForbidden {
		t.Errorf("requester GET /audit = %d, want 403", r.Code)
	}
	nobody := client{t: t, h: h, cookie: s.add(principal())}
	if r := nobody.post("/api/v1/requests", `{}`); r.Code != http.StatusForbidden {
		t.Errorf("role-less POST /requests = %d, want 403", r.Code)
	}
}

// FLOW-002: a rejection needs a visible, non-blank reason.
func TestRejectionReasonRequired(t *testing.T) {
	s := newFakeSessions()
	c := client{t: t, h: publicHandler(unitDeps(s)), cookie: s.add(principal(domain.RoleApprover))}
	for _, b := range []string{`{"version":1}`, `{"version":1,"reason":""}`, `{"version":1,"reason":"  \n"}`} {
		if r := c.post("/api/v1/requests/"+uuid.NewString()+"/reject", b); r.Code != http.StatusBadRequest || r.errCode(t) != "INVALID_REQUEST" {
			t.Errorf("reject %s = %d %s, want 400", b, r.Code, r.Body)
		}
	}
}

func TestMeAndVersionAuthenticated(t *testing.T) {
	s := newFakeSessions()
	p := principal(domain.RoleRequester, domain.RoleApprover)
	p.Groups = []string{"group:eng@example.com"}
	c := client{t: t, h: publicHandler(unitDeps(s)), cookie: s.add(p)}
	r := c.get("/api/v1/me")
	m := r.json(t)
	if r.Code != http.StatusOK || m["identity_id"] != p.IdentityID.String() || m["email"] != p.Email ||
		m["csrf_token"] != "csrf-"+c.cookie || len(m["roles"].([]any)) != 2 || len(m["groups"].([]any)) != 1 {
		t.Fatalf("me = %d %s", r.Code, r.Body)
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("me cacheable: %v", r.Header)
	}
	if r := c.get("/api/v1/version"); r.Code != http.StatusOK || r.json(t)["commit"] != "c" {
		t.Fatalf("version = %d %s", r.Code, r.Body)
	}
	if r := (client{t: t, h: c.h}).get("/api/v1/version"); r.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous version = %d, want 401", r.Code)
	}
	if r := c.get("/api/v1/requests/not-a-uuid"); r.Code != http.StatusBadRequest {
		t.Fatalf("bad id = %d, want 400", r.Code)
	}
}

// Every write documents its body, the CSRF and idempotency headers, the 202
// Accepted shape and the write-path errors (spec 10).
func TestOpenAPIWritesDocumented(t *testing.T) {
	for _, o := range loadSpec(t) {
		if o.method != http.MethodPost || o.integration {
			continue
		}
		name := o.method + " " + o.path
		if o.op.RequestBody == nil {
			t.Errorf("%s: no requestBody", name)
		}
		var refs []string
		for _, p := range o.op.Parameters {
			if r, ok := p["$ref"].(string); ok {
				refs = append(refs, r)
			}
		}
		for _, want := range []string{"#/components/parameters/IdempotencyKey", "#/components/parameters/CSRFToken"} {
			if !slices.Contains(refs, want) {
				t.Errorf("%s: missing parameter %s", name, want)
			}
		}
		for _, code := range []string{"202", "400", "401", "403", "409", "413", "429"} {
			if _, ok := o.op.Responses[code]; !ok {
				t.Errorf("%s: missing response %s", name, code)
			}
		}
	}
}

// The provider chooser shows only what the deployment serves: /me carries the enabled providers
// and whether the catalog has entries.
func TestMeReportsEnabledProviders(t *testing.T) {
	for name, c := range map[string]struct {
		providers []string
		catalog   []api.CatalogItem
		want      []any
		cat       bool
	}{
		"none":    {nil, nil, []any{}, false},
		"aws+cat": {[]string{"aws", "eks"}, []api.CatalogItem{{}}, []any{"aws", "eks"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFakeSessions()
			d := unitDeps(s)
			d.EnabledProviders, d.Catalog = c.providers, c.catalog
			cl := client{t: t, h: publicHandler(d), cookie: s.add(principal(domain.RoleRequester))}
			m := cl.get("/api/v1/me").json(t)
			if got, _ := m["enabled_providers"].([]any); !reflect.DeepEqual(got, c.want) || m["catalog_available"] != c.cat {
				t.Fatalf("me = %v", m)
			}
		})
	}
}
