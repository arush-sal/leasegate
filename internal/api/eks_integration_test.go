//go:build integration

package api_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// EKS fixture (account 111122223333, seeded by seedAWS + seedEKS).
const (
	prodKey    = acctKey + "/eks/us-east-1/prod"   // API mode, allowlisted
	legacyKey  = acctKey + "/eks/us-east-1/legacy" // CONFIG_MAP only
	aliceARN   = "arn:aws:iam::" + acct + ":user/alice"
	bobARN     = "arn:aws:iam::" + acct + ":user/bob"
	aliceEntry = prodKey + "/entry/" + aliceARN
	policyBase = "arn:aws:eks::aws:cluster-access-policy/"
	viewARN    = policyBase + "AmazonEKSViewPolicy"
	editARN    = policyBase + "AmazonEKSEditPolicy"
	prodConfig = `{"allowed_policy_arns":["` + viewARN + `","` + editARN + `"],"allowed_namespaces":["dev","qa"],"allow_cluster_scope":true}`
)

func assoc(entry, arn string) string { return entry + "/assoc/" + arn }

// seedEKS registers prod (API) and legacy (CONFIG_MAP) and discovers both
// clusters as MANAGEABLE and fresh.
func (e *env) seedEKS() {
	admin := e.ids["admin"].IdentityID
	for key, mode := range map[string]string{prodKey: "API", legacyKey: "CONFIG_MAP"} {
		e.exec(`INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key,
			protect_tag_value, eks_config) VALUES ('eks', $1, 'approved', $2, now(), 'managed-by', 'terraform', $3)`, key, admin, prodConfig)
		e.eksResource(key, "resource", nil, map[string]string{"authentication_mode": mode}, false)
	}
}

// eksResource writes a discovered eks row (and, for a resource, its
// MANAGEABLE observation).
func (e *env) eksResource(key, kind string, parents []string, meta map[string]string, tagged bool) {
	var rid uuid.UUID
	if parents == nil {
		parents = []string{}
	}
	if err := e.pool.QueryRow(context.Background(), `INSERT INTO resources (provider, key, kind, parent_keys, metadata)
		VALUES ('eks', $1, $2, $3, $4) RETURNING id`, key, kind, parents, mustJSON(meta)).Scan(&rid); err != nil {
		e.t.Fatal(err)
	}
	if kind == "resource" {
		e.exec(`INSERT INTO protected_resources (resource_id, key, source, tag_protected, observed_at, admin_selection, selected_by,
			selection_reason, selected_at, evidence_digest) VALUES ($1, $2, 'ADMIN_SELECTION', $3, now(), 'MANAGEABLE', $4, 'seed', now(), $5)`,
			rid, key, tagged, e.ids["admin"].IdentityID, fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key))))
	}
}

func eksBody(edge, perm, namespaces string) string {
	ent := `{"kind":"eks_access_policy_association","permission":"` + perm + `"`
	if namespaces != "" {
		ent += `,"eks":{"namespaces":` + namespaces + `}}`
	} else {
		ent += `}`
	}
	return `{"provider":"eks","edge_key":"` + edge + `","entitlement":` + ent + `,"reason":"debug pods","duration_seconds":3600}`
}

func eksEnv(t *testing.T) *env {
	e := newEnv(t)
	e.seedAWS()
	e.seedEKS()
	return e
}

func TestEKSRegistrationAndAllowlist(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	admin := e.as("admin")
	reg := func(key, extra string) string {
		return `{"provider":"eks","scope_key":"` + key + `","protect_tag_key":"managed-by","protect_tag_value":"terraform","reason":"sandbox"` + extra + `}`
	}
	good := reg(prodKey, `,"eks":`+prodConfig)
	for name, tc := range map[string]struct {
		body, code string
		status     int
	}{
		"no allowlist":         {reg(prodKey, ""), "INVALID_REQUEST", 400},
		"empty allowlist":      {reg(prodKey, `,"eks":{"allowed_policy_arns":[],"allowed_namespaces":[],"allow_cluster_scope":true}`), "INVALID_REQUEST", 400},
		"wildcard namespace":   {reg(prodKey, `,"eks":{"allowed_policy_arns":["`+viewARN+`"],"allowed_namespaces":["dev-*"],"allow_cluster_scope":false}`), "INVALID_REQUEST", 400},
		"not a cluster key":    {reg(acct, `,"eks":`+prodConfig), "INVALID_REQUEST", 400},
		"unregistered account": {reg("aws/999988887777/eks/us-east-1/prod", `,"eks":`+prodConfig), "OUT_OF_SCOPE", 403},
		"eks config on aws":    {strings.Replace(reg("222233334444", `,"eks":`+prodConfig), `"eks","scope_key"`, `"aws","scope_key"`, 1), "INVALID_REQUEST", 400},
	} {
		if r := admin.post("/api/v1/admin/scopes", tc.body); r.Code != tc.status || r.errCode(t) != tc.code {
			t.Errorf("%s = %d %s, want %d %s", name, r.Code, r.Body, tc.status, tc.code)
		}
	}
	if r := e.as("requester").post("/api/v1/admin/scopes", good); r.Code != http.StatusForbidden {
		t.Fatalf("requester register = %d", r.Code)
	}
	r := admin.post("/api/v1/admin/scopes", good)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "approved" {
		t.Fatalf("register = %d %s", r.Code, r.Body)
	}
	id := r.json(t)["entity_id"].(string)
	if admin.post("/api/v1/admin/scopes", good).Code != http.StatusConflict {
		t.Fatal("duplicate cluster accepted")
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE action = 'config.scope_register' AND code = 'ALLOW'
		AND input_evidence->'resource'->>'provider' = 'eks' AND input_evidence->'resource'->>'edge_key' = $1`, prodKey); n != 1 {
		t.Fatalf("eks register decisions = %d", n)
	}
	var sc map[string]any
	for _, it := range admin.get("/api/v1/admin/scopes").json(t)["items"].([]any) {
		if m := it.(map[string]any); m["id"] == id {
			sc = m
		}
	}
	if ek, _ := sc["eks"].(map[string]any); ek == nil || ek["allow_cluster_scope"] != true || len(ek["allowed_namespaces"].([]any)) != 2 {
		t.Fatalf("scope view = %v", sc)
	}

	// Allowlist replacement: admin, configuration policy, audited with before/after.
	path := "/api/v1/admin/scopes/" + id + "/eks-allowlist"
	upd := `{"eks":{"allowed_policy_arns":["` + viewARN + `"],"allowed_namespaces":["dev"],"allow_cluster_scope":false},"reason":"narrow"}`
	if r := e.as("requester").post(path, upd); r.Code != http.StatusForbidden {
		t.Fatalf("requester allowlist = %d", r.Code)
	}
	if r := admin.post(path, `{"eks":{"allowed_policy_arns":[],"allowed_namespaces":[],"allow_cluster_scope":true},"reason":"x"}`); r.Code != 400 {
		t.Fatalf("invalid allowlist = %d %s", r.Code, r.Body)
	}
	if r := admin.post(path, strings.Replace(upd, `"narrow"`, `" "`, 1)); r.Code != 400 {
		t.Fatalf("blank reason = %d %s", r.Code, r.Body)
	}
	if r := admin.post("/api/v1/admin/scopes/"+uuid.NewString()+"/eks-allowlist", upd); r.Code != http.StatusNotFound {
		t.Fatalf("unknown scope = %d %s", r.Code, r.Body)
	}
	var awsID string
	if err := e.pool.QueryRow(context.Background(), `SELECT id FROM approved_provider_scopes WHERE provider = 'aws'`).Scan(&awsID); err != nil {
		t.Fatal(err)
	}
	if r := admin.post("/api/v1/admin/scopes/"+awsID+"/eks-allowlist", upd); r.Code != 400 {
		t.Fatalf("aws scope allowlist = %d %s", r.Code, r.Body)
	}
	if r := admin.post(path, upd); r.Code != http.StatusAccepted {
		t.Fatalf("allowlist = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM approved_provider_scopes WHERE id = $1 AND eks_config->>'allow_cluster_scope' = 'false'
		AND eks_config->'allowed_namespaces' = '["dev"]'`, id); n != 1 {
		t.Fatal("allowlist not stored")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'scope' AND entity_id = $1 AND action = 'scope.eks_allowlist_updated'
		AND before_digest IS NOT NULL AND after_digest IS NOT NULL AND before_digest <> after_digest`, id); n != 1 {
		t.Fatal("allowlist audit missing")
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE action = 'config.eks_allowlist' AND code = 'ALLOW'`); n != 1 {
		t.Fatalf("allowlist decisions = %d", n)
	}
}

func TestEKSClusters(t *testing.T) {
	e := eksEnv(t)
	byKey := func(c client, q string) map[string]map[string]any {
		t.Helper()
		r := c.get("/api/v1/eks/clusters" + q)
		if r.Code != http.StatusOK {
			t.Fatalf("clusters = %d %s", r.Code, r.Body)
		}
		out := map[string]map[string]any{}
		for _, it := range r.json(t)["items"].([]any) {
			m := it.(map[string]any)
			out[m["cluster_key"].(string)] = m
		}
		return out
	}
	got := byKey(e.as("requester"), "")
	prod, legacy := got[prodKey], got[legacyKey]
	if len(got) != 2 || prod["name"] != "prod" || prod["region"] != "us-east-1" || prod["account"] != acct ||
		prod["authentication_mode"] != "API" || prod["access_entries_supported"] != true || prod["request_entry_key"] != aliceEntry {
		t.Fatalf("prod = %v", prod)
	}
	if legacy["access_entries_supported"] != false || legacy["authentication_mode"] != "CONFIG_MAP" {
		t.Fatalf("legacy = %v", legacy)
	}
	if al := prod["allowlist"].(map[string]any); len(al["allowed_policy_arns"].([]any)) != 2 {
		t.Fatalf("allowlist = %v", al)
	}
	if got := byKey(e.as("requester2"), ""); got[prodKey]["request_entry_key"] != nil {
		t.Fatalf("unmapped entry key = %v", got[prodKey]["request_entry_key"])
	}
	if got := byKey(e.as("admin"), "?beneficiary_id="+e.ids["requester"].IdentityID.String()); got[prodKey]["request_entry_key"] != aliceEntry {
		t.Fatalf("admin on-behalf = %v", got[prodKey])
	}
	if r := e.as("requester2").get("/api/v1/eks/clusters?beneficiary_id=" + e.ids["requester"].IdentityID.String()); r.Code != http.StatusForbidden {
		t.Fatalf("non-admin beneficiary_id = %d", r.Code)
	}
	// Undiscovered: no mode, not supported.
	e.exec(`DELETE FROM protected_resources WHERE key = $1`, prodKey)
	e.exec(`DELETE FROM resources WHERE key = $1`, prodKey)
	if p := byKey(e.as("requester"), "")[prodKey]; p["authentication_mode"] != nil || p["access_entries_supported"] != false {
		t.Fatalf("undiscovered = %v", p)
	}
}

func TestEKSRequestChecks(t *testing.T) {
	e := eksEnv(t)
	c := e.as("requester")
	for name, tc := range map[string]struct {
		body, code string
		status     int
	}{
		"policy not allowlisted":    {eksBody(assoc(aliceEntry, policyBase+"AmazonEKSAdminPolicy"), "cluster", ""), "OUT_OF_SCOPE", 403},
		"namespace not allowlisted": {eksBody(assoc(aliceEntry, editARN), "namespace", `["prod"]`), "OUT_OF_SCOPE", 403},
		"config map cluster":        {eksBody(assoc(legacyKey+"/entry/"+aliceARN, viewARN), "cluster", ""), "OUT_OF_SCOPE", 403},
		"unregistered cluster":      {eksBody(assoc(acctKey+"/eks/us-east-1/other/entry/"+aliceARN, viewARN), "cluster", ""), "OUT_OF_SCOPE", 403},
		"not the mapped user":       {eksBody(assoc(prodKey+"/entry/"+bobARN, viewARN), "cluster", ""), "NOT_AUTHORIZED", 403},
		"role principal":            {eksBody(assoc(prodKey+"/entry/arn:aws:iam::"+acct+":role/node", viewARN), "cluster", ""), "INVALID_REQUEST", 400},
		"wrong kind":                {strings.Replace(eksBody(assoc(aliceEntry, viewARN), "cluster", ""), "eks_access_policy_association", "iam_user_policy", 1), "INVALID_REQUEST", 400},
		"namespace without list":    {eksBody(assoc(aliceEntry, editARN), "namespace", ""), "INVALID_REQUEST", 400},
		"wildcard namespace":        {eksBody(assoc(aliceEntry, editARN), "namespace", `["d*"]`), "INVALID_REQUEST", 400},
		"eks detail on aws":         {strings.Replace(eksBody(assoc(aliceEntry, viewARN), "cluster", `["dev"]`), `"provider":"eks"`, `"provider":"aws"`, 1), "INVALID_REQUEST", 400},
	} {
		if r := c.post("/api/v1/requests", tc.body); r.Code != tc.status || r.errCode(t) != tc.code {
			t.Errorf("%s = %d %s, want %d %s", name, r.Code, r.Body, tc.status, tc.code)
		}
	}
	if n := e.count(`SELECT count(*) FROM requests`); n != 0 {
		t.Fatalf("%d requests stored for refused EKS requests", n)
	}
	// The mapped user's discovered ARN must still be the key's (recreated user).
	e.exec(`UPDATE resources SET provider_ids = '{"unique_id":"AIDANEW","arn":"arn:aws:iam::111122223333:user/alice"}' WHERE key = $1`, alice)
	if r := c.post("/api/v1/requests", eksBody(assoc(aliceEntry, viewARN), "cluster", "")); r.Code != 403 || r.errCode(t) != "NOT_AUTHORIZED" {
		t.Errorf("recreated user = %d %s", r.Code, r.Body)
	}
	e.exec(`UPDATE resources SET provider_ids = '{"unique_id":"AIDAALICE","arn":"arn:aws:iam::111122223333:user/alice"}' WHERE key = $1`, alice)

	// A node/system entry (non-STANDARD) for the principal is never touched (EKS-002).
	e.eksResource(aliceEntry, "resource", nil, map[string]string{"entry_type": "EC2_LINUX", "principal_arn": aliceARN}, false)
	if r := c.post("/api/v1/requests", eksBody(assoc(aliceEntry, viewARN), "cluster", "")); r.Code != 403 || r.errCode(t) != "OUT_OF_SCOPE" {
		t.Errorf("node entry = %d %s", r.Code, r.Body)
	}
	e.exec(`UPDATE resources SET metadata = '{"entry_type":"STANDARD"}' WHERE key = $1`, aliceEntry)

	// A tag-protected (Terraform) cluster is never a target (TF-001).
	e.exec(`UPDATE protected_resources SET tag_protected = true WHERE key = $1`, prodKey)
	if r := c.post("/api/v1/requests", eksBody(assoc(aliceEntry, viewARN), "cluster", "")); r.Code != 403 || r.errCode(t) != "PROTECTED_TERRAFORM" {
		t.Errorf("protected cluster = %d %s", r.Code, r.Body)
	}
	e.exec(`UPDATE protected_resources SET tag_protected = false WHERE key = $1`, prodKey)

	// Accepted: exact scope, pending approval.
	if r := c.post("/api/v1/requests", eksBody(assoc(aliceEntry, editARN), "namespace", `["qa","dev"]`)); r.Code != http.StatusAccepted || r.json(t)["status"] != "PENDING_APPROVAL" {
		t.Fatalf("namespace request = %d %s", r.Code, r.Body)
	}
}

// T-10 / spec 4.5: one association per policy ARN per entry. A request whose
// scope differs from a live request or an observed association on the same
// edge is a 409 SCOPE_CONFLICT; the exact same scope is compatible.
func TestEKSOverlappingScope(t *testing.T) {
	e := eksEnv(t)
	c := e.as("requester")
	edit := assoc(aliceEntry, editARN)
	if r := c.post("/api/v1/requests", eksBody(edit, "namespace", `["dev"]`)); r.Code != http.StatusAccepted {
		t.Fatalf("first = %d %s", r.Code, r.Body)
	}
	for name, body := range map[string]string{
		"wider namespaces": eksBody(edit, "namespace", `["dev","qa"]`),
		"cluster scope":    eksBody(edit, "cluster", ""),
	} {
		if r := c.post("/api/v1/requests", body); r.Code != http.StatusConflict || r.errCode(t) != "SCOPE_CONFLICT" {
			t.Errorf("%s = %d %s", name, r.Code, r.Body)
		}
	}
	if r := c.post("/api/v1/requests", eksBody(edit, "namespace", `["dev"]`)); r.Code != http.StatusAccepted {
		t.Fatalf("same scope = %d %s", r.Code, r.Body)
	}
	// Once both requests are finished the scope is free again.
	e.exec(`UPDATE requests SET status = 'CANCELLED'`)
	if r := c.post("/api/v1/requests", eksBody(edit, "cluster", "")); r.Code != http.StatusAccepted {
		t.Fatalf("after cancel = %d %s", r.Code, r.Body)
	}

	// An observed (preexisting) association with another scope also conflicts.
	view := assoc(aliceEntry, viewARN)
	e.eksResource(view, "edge", []string{prodKey, alice}, map[string]string{"access_scope_type": "namespace", "access_scope_namespaces": `["dev"]`}, false)
	if r := c.post("/api/v1/requests", eksBody(view, "cluster", "")); r.Code != http.StatusConflict || r.errCode(t) != "SCOPE_CONFLICT" {
		t.Errorf("observed association = %d %s", r.Code, r.Body)
	}
	if r := c.post("/api/v1/requests", eksBody(view, "namespace", `["dev"]`)); r.Code != http.StatusAccepted {
		t.Errorf("observed same scope = %d %s", r.Code, r.Body)
	}
}

func TestEKSReviewAndApproval(t *testing.T) {
	e := eksEnv(t)
	e.eksResource(aliceEntry, "resource", nil, map[string]string{"entry_type": "STANDARD", "principal_arn": aliceARN, "broker_created": "false"}, false)
	view := assoc(aliceEntry, viewARN)
	e.eksResource(view, "edge", []string{prodKey, alice}, map[string]string{"access_scope_type": "cluster"}, false)
	r := e.as("requester").post("/api/v1/requests", eksBody(assoc(aliceEntry, editARN), "namespace", `["dev"]`))
	if r.Code != http.StatusAccepted {
		t.Fatalf("create = %d %s", r.Code, r.Body)
	}
	id := r.json(t)["request_id"].(string)
	got := e.as("approver").get("/api/v1/requests/" + id).json(t)
	rv, ok := got["eks_review"].(map[string]any)
	if !ok || rv["cluster_key"] != prodKey || rv["principal_arn"] != aliceARN || rv["policy_arn"] != editARN ||
		rv["entry_present"] != true || rv["entry_broker_created"] != false || rv["entry_type"] != "STANDARD" {
		t.Fatalf("eks_review = %v", got["eks_review"])
	}
	if sc := rv["scope"].(map[string]any); sc["type"] != "namespace" || len(sc["namespaces"].([]any)) != 1 {
		t.Fatalf("scope = %v", sc)
	}
	codes := map[string]bool{}
	for _, w := range rv["warnings"].([]any) {
		codes[w.(map[string]any)["code"].(string)] = true
	}
	if !codes["NAMESPACE_UNVERIFIED"] || !codes["PREEXISTING_ENTRY"] || codes["EXISTING_ASSOCIATION"] || codes["ACCESS_MODE_UNSUPPORTED"] {
		t.Fatalf("warnings = %v", rv["warnings"])
	}
	// The same-scope observed association is surfaced (the worker reports ALREADY_HAS_ACCESS).
	r = e.as("requester").post("/api/v1/requests", eksBody(view, "cluster", ""))
	if r.Code != http.StatusAccepted {
		t.Fatalf("observed same scope = %d %s", r.Code, r.Body)
	}
	rv2 := e.as("approver").get("/api/v1/requests/" + r.json(t)["request_id"].(string)).json(t)["eks_review"].(map[string]any)
	if ws := mustJSON(rv2["warnings"]); !strings.Contains(ws, "EXISTING_ASSOCIATION") || strings.Contains(ws, "NAMESPACE_UNVERIFIED") {
		t.Fatalf("observed warnings = %s", ws)
	}

	// Approval re-runs the EKS checks: a narrowed allowlist refuses it.
	e.exec(`UPDATE approved_provider_scopes SET eks_config = jsonb_set(eks_config, '{allowed_namespaces}', '["qa"]') WHERE scope_key = $1`, prodKey)
	if r := e.approve("approver", id, 1, ""); r.Code != http.StatusForbidden || r.errCode(t) != "OUT_OF_SCOPE" {
		t.Fatalf("approve after narrowing = %d %s", r.Code, r.Body)
	}
	e.exec(`UPDATE approved_provider_scopes SET eks_config = $2 WHERE scope_key = $1`, prodKey, prodConfig)
	if r := e.approve("approver", id, 1, `"acknowledged_review_digest":"sha256:x"`); r.Code != http.StatusBadRequest {
		t.Fatalf("eks with digest = %d %s", r.Code, r.Body)
	}
	if r := e.approve("approver", id, 1, ""); r.Code != http.StatusAccepted || r.json(t)["grant_id"] == nil {
		t.Fatalf("approve = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM river_job WHERE kind = 'provision_grant'`); n != 1 {
		t.Fatalf("provision jobs = %d", n)
	}
}

// cluster_scope_policy_arns limits which allowlisted policies may be requested cluster-wide.
func TestEKSClusterScopePolicyARNs(t *testing.T) {
	e := eksEnv(t)
	var id string
	if err := e.pool.QueryRow(context.Background(), `SELECT id FROM approved_provider_scopes WHERE scope_key = $1`, prodKey).Scan(&id); err != nil {
		t.Fatal(err)
	}
	upd := `{"eks":{"allowed_policy_arns":["` + viewARN + `","` + editARN + `"],"allowed_namespaces":["dev"],"allow_cluster_scope":false,` +
		`"cluster_scope_policy_arns":["` + viewARN + `"]},"reason":"view only cluster-wide"}`
	if r := e.as("admin").post("/api/v1/admin/scopes/"+id+"/eks-allowlist", upd); r.Code != http.StatusAccepted {
		t.Fatalf("allowlist = %d %s", r.Code, r.Body)
	}
	c := e.as("requester")
	got := c.get("/api/v1/eks/clusters")
	if !strings.Contains(string(got.Body), `"cluster_scope_policy_arns":["`+viewARN+`"]`) {
		t.Fatalf("clusters = %s", got.Body)
	}
	if r := c.post("/api/v1/requests", eksBody(assoc(aliceEntry, editARN), "cluster", "")); r.Code != 403 || r.errCode(t) != "OUT_OF_SCOPE" {
		t.Fatalf("unlisted cluster scope = %d %s", r.Code, r.Body)
	}
	if r := c.post("/api/v1/requests", eksBody(assoc(aliceEntry, viewARN), "cluster", "")); r.Code != http.StatusAccepted {
		t.Fatalf("listed cluster scope = %d %s", r.Code, r.Body)
	}
}
