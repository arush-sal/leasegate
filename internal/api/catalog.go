package api

import (
	"encoding/json/v2"
	"fmt"
	"io/fs"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// CatalogItem is one requestable item of policies/data/catalog.json: an
// existing policy, group or role the beneficiary's mapped IAM user may get.
type CatalogItem struct {
	ID          string             `json:"id"`
	Provider    string             `json:"provider"`
	Title       string             `json:"title"`
	Description string             `json:"description"`
	TargetKey   string             `json:"target_key"`
	Entitlement domain.Entitlement `json:"entitlement"`
	// Emergency marks an emergency template (FLOW-004): only these may be
	// named by POST /admin/emergency-grants template_id.
	Emergency bool `json:"emergency,omitempty"`
}

// LoadCatalog strictly reads data/catalog.json ({"catalog":{"items":[...]}})
// from the policy bundle. Every item must be an aws policy, group or role
// whose entitlement is the one its request edge needs.
func LoadCatalog(fsys fs.FS) ([]CatalogItem, error) {
	b, err := fs.ReadFile(fsys, "data/catalog.json")
	if err != nil {
		return nil, fmt.Errorf("api: catalog: %w", err)
	}
	var doc struct {
		Catalog struct {
			Items []CatalogItem `json:"items"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal(b, &doc, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("api: catalog: %w", err)
	}
	seen := map[string]bool{}
	for _, it := range doc.Catalog.Items {
		acct, _, _, err := awsiam.ParseResourceKey(it.TargetKey)
		_, ent, ok := iamRequestEdge(it.TargetKey, awsiam.UserKey(acct, "x"))
		switch {
		case it.ID == "" || seen[it.ID]:
			return nil, fmt.Errorf("api: catalog: missing or duplicate id %q", it.ID)
		case it.Provider != string(domain.ProviderAWS) || err != nil || !ok:
			return nil, fmt.Errorf("api: catalog %s: target must be an aws policy, group or role key", it.ID)
		case it.Entitlement.Kind != ent.Kind || it.Entitlement.Permission != ent.Permission || it.Entitlement.IAM != nil:
			return nil, fmt.Errorf("api: catalog %s: entitlement must be %s/%s", it.ID, ent.Kind, ent.Permission)
		}
		seen[it.ID] = true
	}
	return doc.Catalog.Items, nil
}

type catalogItemView struct {
	CatalogItem
	RequestEdgeKey string `json:"request_edge_key,omitempty"`
}

// listCatalog fills request_edge_key for the caller's (or, admin only,
// beneficiary_id's) mapped IAM user.
func (s *server) listCatalog(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	ben, err := readBeneficiary(r, p)
	if err != nil {
		return err
	}
	user, err := awsPrincipal(r.Context(), db.New(s.d.Store.Pool), ben)
	if err != nil {
		return err
	}
	items := make([]catalogItemView, 0, len(s.d.Catalog))
	for _, it := range s.d.Catalog {
		v := catalogItemView{CatalogItem: it}
		if edge, _, ok := iamRequestEdge(it.TargetKey, user); ok {
			v.RequestEdgeKey = edge
		}
		items = append(items, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// Eligibility classes in ListResources rank order.
var eligibility = []string{"ELIGIBLE", "STALE", "UNKNOWN", "PROTECTED"}

// awsTypes are the aws resource_type filter values: resource and edge kinds.
var awsTypes = []string{"account", "user", "group", "role", "policy", "user-policy", "group-member", "group-policy",
	"role-policy", "user-custom-policy", "user-assume"}

// requestTargets are what a non-admin may list: requestable aws targets.
var requestTargets = []string{"group", "role", "policy"}

type resourceView struct {
	ID                 uuid.UUID           `json:"id"`
	Provider           string              `json:"provider"`
	Key                string              `json:"key"`
	Kind               string              `json:"kind"`
	ResourceType       string              `json:"resource_type"`
	Name               string              `json:"name"`
	ParentKeys         []string            `json:"parent_keys"`
	Eligibility        string              `json:"eligibility"`
	TagProtected       *bool               `json:"tag_protected,omitempty"`
	AdminSelection     *string             `json:"admin_selection,omitempty"`
	SelectionReason    *string             `json:"selection_reason,omitempty"`
	SelectedBy         *uuid.UUID          `json:"selected_by,omitempty"`
	SelectedAt         *time.Time          `json:"selected_at,omitempty"`
	ObservedAt         *time.Time          `json:"observed_at,omitempty"`
	EvidenceDigest     *string             `json:"evidence_digest,omitempty"`
	Analysis           *iampolicy.Analysis `json:"analysis,omitempty"`
	RequestEdgeKey     string              `json:"request_edge_key,omitempty"`
	RequestEntitlement *domain.Entitlement `json:"request_entitlement,omitempty"`
}

// resourceTypeName is the aws resource or edge type and display name of key.
func resourceTypeName(key, kind string) (string, string) {
	if _, t, id, err := awsiam.ParseResourceKey(key); err == nil {
		if t == awsiam.TypePolicy {
			id = id[strings.LastIndex(id, "/")+1:]
		}
		return string(t), id
	}
	if e, err := awsiam.ParseEdgeKey(key); err == nil {
		return string(e.Kind), strings.TrimPrefix(key, "aws/"+e.Account+"/iam/"+string(e.Kind)+"/")
	}
	return kind, key
}

// listResources lists discovered resources with their read-time eligibility
// (ADR-0012). Admins see everything plus the selection evidence they review;
// everyone else sees only ELIGIBLE aws groups, policies and roles, each with
// the request edge for their mapped IAM user.
// ponytail: policy analysis runs per listed policy row; cache by document hash if pages get slow.
func (s *server) listResources(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	qs := r.URL.Query()
	admin := p.Has(domain.RoleAdmin)
	provider, typ, elig := qs.Get("provider"), qs.Get("resource_type"), qs.Get("eligibility")
	if !slices.Contains(domain.ProviderKinds, domain.ProviderKind(provider)) {
		return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "provider required")
	}
	arg := db.ListResourcesParams{Provider: provider, Before: before, Lim: limit, Now: s.d.Now(),
		TtlSeconds: int32(s.d.EvidenceTTL / time.Second)} //nolint:gosec // G115: TTL <= 24h
	if !admin {
		if !isAWS(provider) || (typ != "" && !slices.Contains(requestTargets, typ)) || (elig != "" && elig != "ELIGIBLE") {
			return errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "only admins list beyond eligible aws groups, policies and roles")
		}
		kind := "resource"
		arg.Kind, elig = &kind, "ELIGIBLE"
	}
	if elig != "" {
		i := slices.Index(eligibility, elig)
		if i < 0 {
			return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "unknown eligibility")
		}
		rank := int32(i) //nolint:gosec // G115: index of a 4-element slice
		arg.Rank = &rank
	}
	switch {
	case typ != "" && (!isAWS(provider) || !slices.Contains(awsTypes, typ)):
		return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "unknown resource_type")
	case typ == "account":
		re := `^aws/[0-9]{12}$`
		arg.KeyRegex = &re
	case typ != "":
		re := `^aws/[0-9]{12}/iam/` + regexp.QuoteMeta(typ) + `/`
		arg.KeyRegex = &re
	case !admin:
		re := `^aws/[0-9]{12}/iam/(group|role|policy)/`
		arg.KeyRegex = &re
	}
	ctx := r.Context()
	q := db.New(s.d.Store.Pool)
	ben, err := readBeneficiary(r, p)
	if err != nil {
		return err
	}
	user, err := awsPrincipal(ctx, q, ben)
	if err != nil {
		return err
	}
	rows, err := q.ListResources(ctx, arg)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, newPage(rows, limit, func(row db.ListResourcesRow) resourceView {
		t, name := resourceTypeName(row.Key, row.Kind)
		v := resourceView{ID: row.ID, Provider: row.Provider, Key: row.Key, Kind: row.Kind, ResourceType: t, Name: name,
			ParentKeys: nonNil(row.ParentKeys), Eligibility: eligibility[min(max(int(row.Rank), 0), 3)]}
		if admin {
			v.TagProtected, v.AdminSelection, v.SelectionReason = row.TagProtected, row.AdminSelection, row.SelectionReason
			v.SelectedBy, v.SelectedAt, v.ObservedAt, v.EvidenceDigest = row.SelectedBy, row.SelectedAt, row.ObservedAt, row.EvidenceDigest
		}
		if t == string(awsiam.TypePolicy) {
			var meta map[string]string
			if json.Unmarshal(row.Metadata, &meta) == nil {
				if doc, err := iampolicy.Parse(meta[awsiam.MetaPolicyDocument]); err == nil {
					a := iampolicy.Analyze(doc, nil)
					v.Analysis = &a
				}
			}
		}
		if edge, ent, ok := iamRequestEdge(row.Key, user); ok && row.Kind == "resource" {
			v.RequestEdgeKey, v.RequestEntitlement = edge, &ent
		}
		return v
	}, func(row db.ListResourcesRow) uuid.UUID { return row.ID }))
	return nil
}

var accountRe = regexp.MustCompile(`^[0-9]{12}$`)

type policyAnalysisView struct {
	Analysis          iampolicy.Analysis  `json:"analysis"`
	SimulatorWarnings []iampolicy.Warning `json:"simulator_warnings"`
	CanonicalDocument string              `json:"canonical_document,omitempty"`
	EdgeKey           string              `json:"edge_key,omitempty"`
}

// analyzePolicy is the read-only static analysis of a custom document or a
// discovered policy (IAM-002). The API never calls AWS, so the advisory
// simulator reports SIMULATOR_UNAVAILABLE. For a document, edge_key is the
// iam_custom_policy edge for the caller's (or beneficiary's) mapped user.
// ponytail: no "matches" (existing policies covering the intent) yet; add with a policy index when the catalog grows.
func (s *server) analyzePolicy(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	qs := r.URL.Query()
	acct, document, policyKey := qs.Get("account_id"), qs.Get("document"), qs.Get("policy_key")
	bad := func(format string, args ...any) error {
		return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, format, args...)
	}
	switch {
	case !accountRe.MatchString(acct):
		return bad("account_id must be a 12-digit AWS account ID")
	case (document == "") == (policyKey == ""):
		return bad("exactly one of document or policy_key is required")
	case len(document) > maxPolicyDocument:
		return bad("document too long")
	}
	req := &domain.IAMEntitlement{RequestedActions: qs["requested_action"], RequestedResources: qs["requested_resource"]}
	if err := validIAMDetail(req); err != nil {
		return err
	}
	ctx := r.Context()
	q := db.New(s.d.Store.Pool)
	if policyKey != "" {
		pacct, t, _, err := awsiam.ParseResourceKey(policyKey)
		if err != nil || t != awsiam.TypePolicy || pacct != acct {
			return bad("policy_key must be a policy key in account_id")
		}
		res, _, meta, err := resourceByKey(ctx, q, policyKey)
		if err != nil {
			return err
		}
		if res == nil || meta[awsiam.MetaPolicyDocument] == "" {
			return errf(http.StatusNotFound, domain.ErrCodeNotFound, "policy not discovered")
		}
		document = meta[awsiam.MetaPolicyDocument]
	}
	doc, err := iampolicy.Parse(document)
	if err != nil {
		return bad("document: %v", err)
	}
	var requested *iampolicy.Requested
	if len(req.RequestedActions)+len(req.RequestedResources) > 0 {
		requested = &iampolicy.Requested{Actions: req.RequestedActions, Resources: req.RequestedResources}
	}
	a := iampolicy.Analyze(doc, requested)
	v := policyAnalysisView{Analysis: a, SimulatorWarnings: iampolicy.Simulate(ctx, nil, doc, a), CanonicalDocument: doc.Canonical}
	if policyKey == "" {
		ben, err := readBeneficiary(r, p)
		if err != nil {
			return err
		}
		user, err := awsPrincipal(ctx, q, ben)
		if err != nil {
			return err
		}
		if uacct, _, name, err := awsiam.ParseResourceKey(user); err == nil && uacct == acct {
			v.EdgeKey = awsiam.Edge{Account: acct, Kind: awsiam.EdgeCustomPolicy, User: name,
				DocumentHash: strings.TrimPrefix(doc.Hash, "sha256:")}.Key()
		}
	}
	writeJSON(w, http.StatusOK, v)
	return nil
}

// mockPrincipalRe bounds the email local part a dev mock principal is named after.
var mockPrincipalRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// mockStates maps the read-time eligibility rank (ListResources) to the UI's request states.
var mockStates = []string{"eligible", "stale", "unreviewed", "protected"}

type mockRequestable struct {
	EdgeKey     string             `json:"edge_key"`
	Name        string             `json:"name"`
	State       string             `json:"state"` // eligible | stale | unreviewed | protected
	Provider    string             `json:"provider"`
	Entitlement domain.Entitlement `json:"entitlement"`
}

// mockRequestables (dev, mock provider only) lists the beneficiary's mock edges. A user's mock principal is
// mock:resource/<email local part>-dev and its edges mock:edge/<principal name>:<target>, as tests/fixtures/dev/seed.sql
// names them. ponytail: a naming convention, not an identity mapping; the mock provider never runs in production.
func (s *server) mockRequestables(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	if s.d.ProvidersMode != "mock" && s.d.ProvidersMode != "fake" { // fake mode keeps the mock provider
		return errf(http.StatusNotFound, domain.ErrCodeNotFound, "mock provider not enabled")
	}
	ben, err := readBeneficiary(r, p)
	if err != nil {
		return err
	}
	ctx, q := r.Context(), db.New(s.d.Store.Pool)
	email := p.Email
	if ben != p.IdentityID {
		ident, err := q.GetIdentity(ctx, ben)
		if err != nil {
			return found(err)
		}
		email = ident.Email
	}
	local, _, _ := strings.Cut(strings.ToLower(email), "@")
	out := struct {
		PrincipalKey string            `json:"principal_key"`
		Items        []mockRequestable `json:"items"`
	}{Items: []mockRequestable{}}
	if !mockPrincipalRe.MatchString(local) {
		writeJSON(w, http.StatusOK, out)
		return nil
	}
	name := local + "-dev"
	out.PrincipalKey = "mock:resource/" + name
	kind, re := "edge", "^mock:edge/"+regexp.QuoteMeta(name)+":"
	rows, err := q.ListResources(ctx, db.ListResourcesParams{Provider: string(domain.ProviderMock), Kind: &kind, KeyRegex: &re,
		Lim: 200, Now: s.d.Now(), TtlSeconds: int32(s.d.EvidenceTTL / time.Second)}) //nolint:gosec // G115: TTL <= 24h
	if err != nil {
		return err
	}
	for _, row := range rows {
		out.Items = append(out.Items, mockRequestable{EdgeKey: row.Key, Name: strings.TrimPrefix(row.Key, "mock:edge/"+name+":"),
			State: mockStates[min(max(int(row.Rank), 0), 3)], Provider: row.Provider,
			Entitlement: domain.Entitlement{Kind: "mock_edge", Permission: "read"}})
	}
	slices.SortFunc(out.Items, func(a, b mockRequestable) int { return strings.Compare(a.EdgeKey, b.EdgeKey) })
	writeJSON(w, http.StatusOK, out)
	return nil
}
