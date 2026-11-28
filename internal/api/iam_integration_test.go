//go:build integration

package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
)

// AWS fixture (account 111122223333) seeded by seedAWS.
const (
	acct      = "111122223333"
	acctKey   = "aws/" + acct
	alice     = acctKey + "/iam/user/alice" // mapped to "requester"
	bob       = acctKey + "/iam/user/bob"   // unmapped
	broadARN  = "arn:aws:iam::" + acct + ":policy/ReadLogs"
	narrowARN = "arn:aws:iam::" + acct + ":policy/Narrow"
	tagARN    = "arn:aws:iam::" + acct + ":policy/TfManaged"
	broadPol  = acctKey + "/iam/policy/" + broadARN
	narrowPol = acctKey + "/iam/policy/" + narrowARN
	tagPol    = acctKey + "/iam/policy/" + tagARN
	devs      = acctKey + "/iam/group/devs"
	deployR   = acctKey + "/iam/role/deploy"
	foreignR  = acctKey + "/iam/role/foreign"
	devsPol   = acctKey + "/iam/group-policy/devs/" + broadARN // observed only
)

// deriveIAM derives IAM and EKS edge parents like cmd/leasegate deriveParents.
func deriveIAM(k string) ([]string, bool) {
	if p, ok := awsiam.DeriveParents(k); ok {
		return p, true
	}
	return eks.DeriveParents(k)
}

var testCatalog = []api.CatalogItem{{ID: "devs", Provider: "aws", Title: "Developers", Description: "group", TargetKey: devs,
	Entitlement: domain.Entitlement{Kind: awsiam.KindGroupMember, Permission: awsiam.PermMember}}}

// fakeReview is a deterministic stand-in for awsiam.BuildReview: a document
// containing "*" needs acknowledgment, iam:PassRole is escalation, a trust
// containing "other-account" is OUT_OF_SCOPE.
func fakeReview(in awsiam.ReviewInput) (iampolicy.Review, error) {
	docs := in.PolicyDocuments
	if in.Entitlement.IAM != nil && in.Entitlement.IAM.PolicyDocument != "" {
		docs = map[string]string{"custom": in.Entitlement.IAM.PolicyDocument}
	}
	rv := iampolicy.Review{Changes: []iampolicy.Change{{Operation: "X", PrincipalKey: in.Edge.UserKey(), TargetKey: in.Edge.Key()}},
		Residual: iampolicy.Residual{Kind: iampolicy.ResidualPropagation, MaxSeconds: 60, Note: "propagation"}}
	h := sha256.New()
	fmt.Fprintln(h, in.Edge.Key(), in.PrincipalUniqueID, in.TrustPolicy)
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range docs {
			if !yield(k) {
				return
			}
		}
	}) {
		a := iampolicy.Analysis{DocumentHash: k, RequiresAck: strings.Contains(docs[k], `"*"`) || strings.Contains(docs[k], `*"`)}
		if strings.Contains(docs[k], "iam:PassRole") {
			a.Warnings = append(a.Warnings, iampolicy.Warning{Code: iampolicy.WarnPrivilegeEscalation})
		}
		rv.Analyses = append(rv.Analyses, iampolicy.SourceAnalysis{SourceKey: k, Analysis: a})
		rv.RequiresAck = rv.RequiresAck || a.RequiresAck
		fmt.Fprintln(h, k, docs[k])
	}
	if in.Edge.Kind == awsiam.EdgeRoleAssume {
		v := iampolicy.TrustDelegatesToAccount
		if strings.Contains(in.TrustPolicy, "other-account") {
			v = iampolicy.TrustOutOfScope
		}
		rv.Trust = &iampolicy.Trust{Verdict: v}
		rv.Residual = iampolicy.Residual{Kind: iampolicy.ResidualSTSSession, MaxSeconds: in.RoleMaxSessionSeconds, Note: "sts"}
	}
	rv.Digest = fmt.Sprintf("sha256:%x", h.Sum(nil))
	return rv, nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// seedAWS registers the account scope, discovers the fixture resources
// (MANAGEABLE and fresh unless noted) and maps "requester" to alice.
func (e *env) seedAWS() {
	admin := e.ids["admin"].IdentityID
	e.exec(`INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, protect_tag_key, protect_tag_value)
		VALUES ('aws', $1, 'approved', $2, now(), 'managed-by', 'terraform')`, acct, admin)
	res := func(key string, ids, meta map[string]string, tagged bool) {
		var rid uuid.UUID
		if err := e.pool.QueryRow(context.Background(), `INSERT INTO resources (provider, key, kind, provider_ids, metadata)
			VALUES ('aws', $1, 'resource', $2, $3) RETURNING id`, key, mustJSON(ids), mustJSON(meta)).Scan(&rid); err != nil {
			e.t.Fatal(err)
		}
		e.exec(`INSERT INTO protected_resources (resource_id, key, source, tag_protected, observed_at, admin_selection, selected_by,
			selection_reason, selected_at, evidence_digest) VALUES ($1, $2, 'ADMIN_SELECTION', $3, now(), 'MANAGEABLE', $4, 'seed', now(), $5)`,
			rid, key, tagged, admin, fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key))))
	}
	user := func(name string) map[string]string {
		return map[string]string{"arn": "arn:aws:iam::" + acct + ":user/" + name, "unique_id": "AIDA" + strings.ToUpper(name), "name": name}
	}
	res(acctKey, map[string]string{}, map[string]string{}, false)
	res(alice, user("alice"), map[string]string{}, false)
	res(bob, user("bob"), map[string]string{}, false)
	res(broadPol, map[string]string{"arn": broadARN}, map[string]string{"policy_document": `{"Statement":[{"Action":"logs:Get*","Resource":"*"}]}`}, false)
	res(narrowPol, map[string]string{"arn": narrowARN}, map[string]string{"policy_document": `{"Statement":[{"Action":"logs:GetLogEvents","Resource":"arn:aws:logs:x"}]}`}, false)
	res(tagPol, map[string]string{"arn": tagARN}, map[string]string{"policy_document": `{}`}, true)
	res(devs, map[string]string{}, map[string]string{"inline_policies": `{"extra":"{\"Action\":\"s3:GetObject\"}"}`}, false)
	res(deployR, map[string]string{}, map[string]string{"trust_policy": "delegates", "max_session_seconds": "3600"}, false)
	res(foreignR, map[string]string{}, map[string]string{"trust_policy": "other-account"}, false)
	e.exec(`INSERT INTO resources (provider, key, kind, parent_keys) VALUES ('aws', $1, 'edge', $2)`, devsPol, []string{devs, broadPol, acctKey})
	e.exec(`INSERT INTO identity_mappings (identity_id, provider, provider_principal_id, provider_principal_name, verification_method,
		reviewer_id, proof_at, status) VALUES ($1, 'aws', 'AIDAALICE', $2, 'admin_review', $3, now(), 'active')`, e.ids["requester"].IdentityID, alice, admin)
}

func iamBody(edge, kind, perm, iam string) string {
	ent := `{"kind":"` + kind + `","permission":"` + perm + `"`
	if iam != "" {
		ent += `,"iam":` + iam
	}
	return `{"provider":"aws","edge_key":"` + edge + `","entitlement":` + ent + `},"reason":"debug","duration_seconds":3600}`
}

func userPolicy(user, arn string) string { return acctKey + "/iam/user-policy/" + user + "/" + arn }

func TestIAMRequestHardChecks(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	c := e.as("requester")
	for name, tc := range map[string]struct {
		body, code string
		status     int
	}{
		"group policy attach (I6)":  {iamBody(devsPol, "iam_user_policy", "attach", ""), "OUT_OF_SCOPE", 403},
		"unapproved account":        {iamBody("aws/999988887777/iam/user-policy/alice/arn:aws:iam::999988887777:policy/X", "iam_user_policy", "attach", ""), "OUT_OF_SCOPE", 403},
		"kind mismatch":             {iamBody(userPolicy("alice", narrowARN), "iam_group_member", "member", ""), "INVALID_REQUEST", 400},
		"document on non-custom":    {iamBody(userPolicy("alice", narrowARN), "iam_user_policy", "attach", `{"policy_document":"{}"}`), "INVALID_REQUEST", 400},
		"not the mapped user":       {iamBody(userPolicy("bob", narrowARN), "iam_user_policy", "attach", ""), "NOT_AUTHORIZED", 403},
		"foreign role trust":        {iamBody(acctKey+"/iam/user-assume/alice/foreign", "iam_role_assume", "assume", ""), "OUT_OF_SCOPE", 403},
		"tag-protected policy":      {iamBody(userPolicy("alice", tagARN), "iam_user_policy", "attach", ""), "PROTECTED_TERRAFORM", 403},
		"undiscovered policy":       {iamBody(userPolicy("alice", "arn:aws:iam::"+acct+":policy/Ghost"), "iam_user_policy", "attach", ""), "OWNERSHIP_UNKNOWN", 403},
		"bad key":                   {iamBody(acctKey+"/iam/user-policy/alice", "iam_user_policy", "attach", ""), "INVALID_REQUEST", 400},
		"custom without a document": {iamBody(acctKey+"/iam/user-custom-policy/alice/"+strings.Repeat("a", 64), "iam_custom_policy", "attach", ""), "INVALID_REQUEST", 400},
	} {
		if r := c.post("/api/v1/requests", tc.body); r.Code != tc.status || r.errCode(t) != tc.code {
			t.Errorf("%s = %d %s, want %d %s", name, r.Code, r.Body, tc.status, tc.code)
		}
	}
	// No mapping at all.
	if r := e.as("requester2").post("/api/v1/requests", iamBody(userPolicy("alice", narrowARN), "iam_user_policy", "attach", "")); r.Code != 403 || r.errCode(t) != "NOT_AUTHORIZED" {
		t.Errorf("unmapped beneficiary = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM requests`); n != 0 {
		t.Fatalf("%d requests stored for refused IAM requests", n)
	}
	// A recreated same-name user (new unique ID) no longer matches the mapping.
	e.exec(`UPDATE resources SET provider_ids = '{"unique_id":"AIDANEW"}' WHERE key = $1`, alice)
	if r := c.post("/api/v1/requests", iamBody(userPolicy("alice", narrowARN), "iam_user_policy", "attach", "")); r.Code != 403 || r.errCode(t) != "NOT_AUTHORIZED" {
		t.Errorf("recreated user = %d %s", r.Code, r.Body)
	}
}

func (e *env) createIAM(name, body string) string {
	e.t.Helper()
	r := e.as(name).post("/api/v1/requests", body)
	if r.Code != http.StatusAccepted || r.json(e.t)["status"] != "PENDING_APPROVAL" {
		e.t.Fatalf("create IAM %s: %d %s", body, r.Code, r.Body)
	}
	return r.json(e.t)["request_id"].(string)
}

func reviewOf(t *testing.T, r resp) map[string]any {
	t.Helper()
	rv, ok := r.json(t)["iam_review"].(map[string]any)
	if !ok {
		t.Fatalf("no iam_review: %s", r.Body)
	}
	return rv
}

// IAM-003: a review that needs acknowledgment is approved only with its exact
// digest; the approval stores the digest and the acknowledgment.
func TestIAMApprovalBindsReviewDigest(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	broad := e.createIAM("requester", iamBody(userPolicy("alice", broadARN), "iam_user_policy", "attach", ""))
	rv := reviewOf(t, e.as("approver").get("/api/v1/requests/"+broad))
	digest, _ := rv["digest"].(string)
	if rv["requires_ack"] != true || !strings.HasPrefix(digest, "sha256:") || len(rv["analyses"].([]any)) != 1 {
		t.Fatalf("review = %v", rv)
	}
	for _, extra := range []string{"", `"acknowledged_review_digest":"sha256:` + strings.Repeat("0", 64) + `"`} {
		if r := e.approve("approver", broad, 1, extra); r.Code != http.StatusConflict || r.errCode(t) != "BROADER_SCOPE_REQUIRES_ACK" {
			t.Fatalf("approve %q = %d %s", extra, r.Code, r.Body)
		}
	}
	if r := e.approve("approver", broad, 1, `"acknowledged_review_digest":"`+digest+`"`); r.Code != http.StatusAccepted {
		t.Fatalf("acknowledged approve = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM approvals WHERE request_id = $1 AND iam_review_digest = $2 AND broader_scope_acknowledged`, broad, digest); n != 1 {
		t.Fatal("approval does not bind the acknowledged digest")
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = 'data.leasegate.approval.decision' AND code = 'ALLOW'
		AND input_evidence->'iam'->>'acknowledged' = 'true' AND input_evidence->'iam'->'review'->>'digest' = $1`, digest); n != 1 {
		t.Fatal("policy input lacks the acknowledged review")
	}
	got := e.as("requester").get("/api/v1/requests/" + broad).json(t)
	if ap := got["approval"].(map[string]any); ap["iam_review_digest"] != digest || ap["broader_scope_acknowledged"] != true {
		t.Fatalf("approval view = %v", ap)
	}
	g := e.as("requester").get("/api/v1/grants/" + got["grant_id"].(string)).json(t)
	if re, _ := g["residual_exposure"].(map[string]any); re["kind"] != "PROPAGATION" || re["until"] != nil {
		t.Fatalf("grant residual = %v", g["residual_exposure"])
	}
	// Codex P2 M1/M3: once the grant was active, sessions may have been
	// issued under permissions since narrowed: the conservative STS bound,
	// in the list response too (the grants screen reads the list).
	e.exec(`UPDATE grants SET activated_at = now(), expires_at = now() + make_interval(secs => approved_duration_seconds) WHERE id = $1`, got["grant_id"])
	g = e.as("requester").get("/api/v1/grants/" + got["grant_id"].(string)).json(t)
	if re, _ := g["residual_exposure"].(map[string]any); re["kind"] != "STS_SESSION" || re["max_seconds"] != float64(iampolicy.MaxSTSSessionSeconds) {
		t.Fatalf("active grant residual = %v", g["residual_exposure"])
	}
	list := e.as("requester").get("/api/v1/grants").json(t)
	if it := list["items"].([]any)[0].(map[string]any); it["residual_exposure"] == nil {
		t.Fatalf("list item without residual exposure: %v", it)
	}

	// A clean review is approved without acknowledgment; the digest is still bound.
	narrow := e.createIAM("requester", iamBody(userPolicy("alice", narrowARN), "iam_user_policy", "attach", ""))
	if r := e.approve("approver", narrow, 1, ""); r.Code != http.StatusAccepted {
		t.Fatalf("clean approve = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM approvals WHERE request_id = $1 AND iam_review_digest LIKE 'sha256:%' AND NOT broader_scope_acknowledged`, narrow); n != 1 {
		t.Fatal("clean approval row")
	}
	// The worker records the review's residual bound before activation. A persisted PROPAGATION bound is derived
	// from the approved (frozen) policy and is disclosed as is; a persisted STS bound is not: a role's
	// MaxSessionDuration can be raised while the grant is active (Codex polish H), so the 12 h STS maximum.
	ng := e.as("requester").get("/api/v1/requests/" + narrow).json(t)["grant_id"].(string)
	e.exec(`UPDATE grants SET residual_kind = 'STS_SESSION', residual_max_seconds = 3600 WHERE id = $1`, ng)
	e.exec(`UPDATE grants SET activated_at = now(), expires_at = now() + make_interval(secs => approved_duration_seconds),
		revoke_verified_at = '2026-01-01T00:00:00Z' WHERE id = $1`, ng)
	g = e.as("requester").get("/api/v1/grants/" + ng).json(t)
	if re, _ := g["residual_exposure"].(map[string]any); re["kind"] != "STS_SESSION" ||
		re["max_seconds"] != float64(iampolicy.MaxSTSSessionSeconds) || re["until"] != "2026-01-01T12:00:00Z" {
		t.Fatalf("persisted STS residual = %v", g["residual_exposure"])
	}
	pg := e.as("requester").get("/api/v1/requests/" + broad).json(t)["grant_id"].(string)
	e.exec(`ALTER TABLE grants DISABLE TRIGGER grants_residual_frozen`) // pg is already active; seed its bound
	e.exec(`UPDATE grants SET residual_kind = 'PROPAGATION', residual_max_seconds = 0,
		revoke_verified_at = '2026-01-01T00:00:00Z' WHERE id = $1`, pg)
	e.exec(`ALTER TABLE grants ENABLE TRIGGER grants_residual_frozen`)
	g = e.as("requester").get("/api/v1/grants/" + pg).json(t)
	if re, _ := g["residual_exposure"].(map[string]any); re["kind"] != "PROPAGATION" || re["until"] != "2026-01-01T00:00:00Z" {
		t.Fatalf("persisted propagation residual = %v", g["residual_exposure"])
	}
	if _, err := e.pool.Exec(context.Background(), `UPDATE grants SET residual_max_seconds = 60 WHERE id = $1`, ng); err == nil {
		t.Fatal("residual bound changed after activation")
	}

	// Group membership reviews every group policy (attached and inline); role
	// assume carries the trust verdict and the STS residual.
	group := e.createIAM("requester", iamBody(acctKey+"/iam/group-member/devs/alice", "iam_group_member", "member", ""))
	if a := reviewOf(t, e.as("approver").get("/api/v1/requests/"+group))["analyses"].([]any); len(a) != 2 {
		t.Fatalf("group analyses = %v", a)
	}
	role := e.createIAM("requester", iamBody(acctKey+"/iam/user-assume/alice/deploy", "iam_role_assume", "assume", ""))
	rr := reviewOf(t, e.as("approver").get("/api/v1/requests/"+role))
	if rr["trust"].(map[string]any)["verdict"] != "DELEGATES_TO_ACCOUNT" || rr["residual"].(map[string]any)["max_seconds"] != float64(3600) {
		t.Fatalf("role review = %v", rr)
	}

	// Evidence changing after acknowledgment is a new digest: the old one no longer approves.
	stale := e.createIAM("requester", iamBody(userPolicy("alice", broadARN), "iam_user_policy", "attach", `{"requested_actions":["logs:GetLogEvents"]}`))
	old := reviewOf(t, e.as("approver").get("/api/v1/requests/"+stale))["digest"].(string)
	e.exec(`UPDATE resources SET metadata = '{"policy_document":"{\"Action\":\"*\"}"}' WHERE key = $1`, broadPol)
	if r := e.approve("approver", stale, 1, `"acknowledged_review_digest":"`+old+`"`); r.Code != http.StatusConflict || r.errCode(t) != "BROADER_SCOPE_REQUIRES_ACK" {
		t.Fatalf("stale acknowledgment = %d %s", r.Code, r.Body)
	}
	// Rejecting never needs the review.
	e.exec(`UPDATE identity_mappings SET status = 'revoked'`)
	if r := e.as("approver").post("/api/v1/requests/"+stale+"/reject", `{"version":1,"reason":"no"}`); r.Code != http.StatusAccepted {
		t.Fatalf("reject = %d %s", r.Code, r.Body)
	}
}

func TestIAMCustomPolicyRequest(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	c := e.as("requester")
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::logs/*"}]}`
	r := c.get("/api/v1/iam/policy-analysis?account_id=" + acct + "&document=" + url.QueryEscape(doc))
	if r.Code != http.StatusOK {
		t.Fatalf("analysis = %d %s", r.Code, r.Body)
	}
	edge, _ := r.json(t)["edge_key"].(string)
	if !strings.HasPrefix(edge, acctKey+"/iam/user-custom-policy/alice/") {
		t.Fatalf("edge_key = %q", edge)
	}
	iam := `{"policy_document":` + mustJSON(doc) + `}`
	e.createIAM("requester", iamBody(edge, "iam_custom_policy", "attach", iam))
	other := acctKey + "/iam/user-custom-policy/alice/" + strings.Repeat("b", 64)
	if r := c.post("/api/v1/requests", iamBody(other, "iam_custom_policy", "attach", iam)); r.Code != 400 {
		t.Fatalf("hash mismatch = %d %s", r.Code, r.Body)
	}
	if r := c.post("/api/v1/requests", iamBody(edge, "iam_custom_policy", "attach", `{"policy_document":"{\"Principal\":\"*\"}"}`)); r.Code != 400 {
		t.Fatalf("invalid document = %d %s", r.Code, r.Body)
	}
}

func TestPolicyAnalysisValidation(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	c := e.as("requester")
	for _, q := range []string{
		"account_id=1&document=x",
		"account_id=" + acct,
		"account_id=" + acct + "&document=x&policy_key=" + url.QueryEscape(narrowPol),
		"account_id=999988887777&policy_key=" + url.QueryEscape(narrowPol),
		"account_id=" + acct + "&document=not-json",
	} {
		if r := c.get("/api/v1/iam/policy-analysis?" + q); r.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", q, r.Code, r.Body)
		}
	}
	if r := c.get("/api/v1/iam/policy-analysis?account_id=" + acct + "&policy_key=" + url.QueryEscape(acctKey+"/iam/policy/arn:aws:iam::"+acct+":policy/Ghost")); r.Code != http.StatusNotFound {
		t.Errorf("undiscovered policy = %d %s", r.Code, r.Body)
	}
	if r := c.get("/api/v1/iam/policy-analysis?account_id=" + acct + "&document=x&beneficiary_id=" + e.ids["requester2"].IdentityID.String()); r.Code != http.StatusForbidden && r.Code != http.StatusBadRequest {
		t.Errorf("non-admin beneficiary_id = %d %s", r.Code, r.Body)
	}
}

func TestResourcesAndCatalog(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	keys := func(r resp) map[string]map[string]any {
		t.Helper()
		if r.Code != http.StatusOK {
			t.Fatalf("list = %d %s", r.Code, r.Body)
		}
		out := map[string]map[string]any{}
		for _, it := range r.json(t)["items"].([]any) {
			m := it.(map[string]any)
			out[m["key"].(string)] = m
		}
		return out
	}
	// A requester sees only eligible groups, policies and roles, with the edge for their mapped user.
	mine := keys(e.as("requester").get("/api/v1/resources?provider=aws"))
	if _, ok := mine[tagPol]; ok || mine[alice] != nil || mine[acctKey] != nil || mine[devsPol] != nil {
		t.Fatalf("requester sees non-requestable rows: %v", slices.Collect(func(y func(string) bool) {
			for k := range mine {
				y(k)
			}
		}))
	}
	if m := mine[narrowPol]; m == nil || m["eligibility"] != "ELIGIBLE" || m["request_edge_key"] != userPolicy("alice", narrowARN) ||
		m["admin_selection"] != nil || m["name"] != "Narrow" {
		t.Fatalf("narrow policy row = %v", m)
	}
	if m := mine[devs]; m == nil || m["request_edge_key"] != acctKey+"/iam/group-member/devs/alice" {
		t.Fatalf("group row = %v", m)
	}
	for _, q := range []string{"provider=aws&resource_type=user", "provider=aws&eligibility=PROTECTED", "provider=mock"} {
		if r := e.as("requester").get("/api/v1/resources?" + q); r.Code != http.StatusForbidden {
			t.Errorf("requester %s = %d", q, r.Code)
		}
	}
	// Admins see every class and the selection evidence.
	prot := keys(e.as("admin").get("/api/v1/resources?provider=aws&eligibility=PROTECTED"))
	if m := prot[tagPol]; len(prot) != 1 || m == nil || m["tag_protected"] != true || m["evidence_digest"] == nil {
		t.Fatalf("protected = %v", prot)
	}
	e.exec(`UPDATE protected_resources SET observed_at = now() - interval '25 hours' WHERE key = $1`, bob)
	if users := keys(e.as("admin").get("/api/v1/resources?provider=aws&resource_type=user&eligibility=STALE")); len(users) != 1 || users[bob] == nil {
		t.Fatalf("stale users = %v", users)
	}
	if edges := keys(e.as("admin").get("/api/v1/resources?provider=aws&resource_type=group-policy")); edges[devsPol]["eligibility"] != "ELIGIBLE" {
		t.Fatalf("edge = %v", edges)
	}
	if r := e.as("admin").get("/api/v1/resources?provider=aws&resource_type=bogus"); r.Code != 400 {
		t.Fatalf("bad type = %d", r.Code)
	}

	// Catalog: request_edge_key only for a mapped caller; beneficiary_id is admin-only.
	item := func(r resp) map[string]any {
		t.Helper()
		items := r.json(t)["items"].([]any)
		if r.Code != 200 || len(items) != 1 {
			t.Fatalf("catalog = %d %s", r.Code, r.Body)
		}
		return items[0].(map[string]any)
	}
	if it := item(e.as("requester").get("/api/v1/catalog")); it["request_edge_key"] != acctKey+"/iam/group-member/devs/alice" {
		t.Fatalf("catalog item = %v", it)
	}
	if it := item(e.as("requester2").get("/api/v1/catalog")); it["request_edge_key"] != nil {
		t.Fatalf("unmapped catalog item = %v", it)
	}
	ben := "?beneficiary_id=" + e.ids["requester"].IdentityID.String()
	if r := e.as("requester2").get("/api/v1/catalog" + ben); r.Code != http.StatusForbidden {
		t.Fatalf("non-admin beneficiary_id = %d", r.Code)
	}
	if it := item(e.as("admin").get("/api/v1/catalog" + ben)); it["request_edge_key"] != acctKey+"/iam/group-member/devs/alice" {
		t.Fatalf("admin on-behalf catalog = %v", it)
	}
	me := e.as("requester").get("/api/v1/me").json(t)
	if m := me["identity_mappings"].([]any); len(m) != 1 || m[0].(map[string]any)["principal_key"] != alice {
		t.Fatalf("me mappings = %v", me["identity_mappings"])
	}
}

func TestConfigurationEndpoints(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	admin := e.as("admin")
	scope := `{"provider":"aws","scope_key":"222233334444","protect_tag_key":"managed-by","protect_tag_value":"terraform","reason":"sandbox"}`
	if r := e.as("requester").post("/api/v1/admin/scopes", scope); r.Code != http.StatusForbidden {
		t.Fatalf("requester register = %d", r.Code)
	}
	r := admin.post("/api/v1/admin/scopes", scope)
	if r.Code != http.StatusAccepted || r.json(t)["status"] != "approved" || r.json(t)["entity_id"] == nil {
		t.Fatalf("register = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE entrypoint = 'data.leasegate.configuration.decision' AND code = 'ALLOW'
		AND action = 'config.scope_register'`); n != 1 {
		t.Fatalf("configuration decisions = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'scope' AND entity_id = $1 AND action = 'scope.registered'`, r.json(t)["entity_id"]); n != 1 {
		t.Fatal("scope audit missing")
	}
	if r := admin.post("/api/v1/admin/scopes", scope); r.Code != http.StatusConflict {
		t.Fatalf("duplicate scope = %d %s", r.Code, r.Body)
	}
	for _, b := range []string{
		strings.Replace(scope, `"sandbox"`, `" "`, 1),
		strings.Replace(scope, "222233334444", "2222", 1),
		strings.Replace(scope, `"aws"`, `"github"`, 1),
	} {
		if r := admin.post("/api/v1/admin/scopes", b); r.Code != http.StatusBadRequest {
			t.Errorf("register %s = %d", b, r.Code)
		}
	}
	if items := admin.get("/api/v1/admin/scopes").json(t)["items"].([]any); len(items) != 3 { // mock s1, aws seed, new
		t.Fatalf("scopes = %v", items)
	}
	// A stale admin role is refused and the denial recorded.
	stale := e.ids["admin"]
	stale.SessionID, stale.GroupsVerifiedAt = uuid.New(), time.Now().Add(-time.Hour)
	sc := client{t: t, h: e.h, cookie: e.s.add(stale)}
	if r := sc.post("/api/v1/admin/scopes", strings.Replace(scope, "222233334444", "333344445555", 1)); r.Code != http.StatusForbidden || r.errCode(t) != "NOT_AUTHORIZED" {
		t.Fatalf("stale admin = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'scope.register.denied'`); n != 1 {
		t.Fatalf("denial audits = %d", n)
	}

	// Resource selection binds the reviewed evidence digest and never touches the tag.
	rows := admin.get("/api/v1/resources?provider=aws&resource_type=policy&eligibility=PROTECTED").json(t)["items"].([]any)
	tagged := rows[0].(map[string]any)
	path := "/api/v1/admin/resources/" + tagged["id"].(string) + "/selection"
	sel := func(selection, digest string) resp {
		return admin.post(path, `{"selection":"`+selection+`","reason":"terraform owns it","evidence_digest":"`+digest+`"}`)
	}
	if r := sel("EXCLUDED", "sha256:other"); r.Code != http.StatusConflict {
		t.Fatalf("stale digest = %d %s", r.Code, r.Body)
	}
	if r := sel("EXCLUDED", tagged["evidence_digest"].(string)); r.Code != http.StatusAccepted || r.json(t)["entity_id"] != tagged["id"] {
		t.Fatalf("select = %d %s", r.Code, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM protected_resources WHERE key = $1 AND admin_selection = 'EXCLUDED' AND tag_protected AND selection_reason = 'terraform owns it'`, tagPol); n != 1 {
		t.Fatal("selection not stored, or the tag changed")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'resource' AND action = 'resource.selected'`); n != 1 {
		t.Fatal("selection audit missing")
	}
	if r := sel("PROTECTED", tagged["evidence_digest"].(string)); r.Code != http.StatusBadRequest {
		t.Fatalf("bad selection = %d", r.Code)
	}
	var edgeID string
	if err := e.pool.QueryRow(context.Background(), `SELECT id FROM resources WHERE key = $1`, devsPol).Scan(&edgeID); err != nil {
		t.Fatal(err)
	}
	if r := admin.post("/api/v1/admin/resources/"+edgeID+"/selection", `{"selection":"MANAGEABLE","reason":"x","evidence_digest":"sha256:x"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("edge selection = %d %s", r.Code, r.Body)
	}

	// Identity mappings: discovered user only, unambiguous both ways, revocable.
	r2 := e.ids["requester2"].IdentityID.String()
	mapBody := func(identity, key string) string {
		return `{"identity_id":"` + identity + `","provider":"aws","principal_key":"` + key + `","reason":"verified with the user"}`
	}
	if r := admin.post("/api/v1/admin/identity-mappings", mapBody(r2, acctKey+"/iam/user/ghost")); r.Code != http.StatusBadRequest {
		t.Fatalf("undiscovered user = %d", r.Code)
	}
	if r := admin.post("/api/v1/admin/identity-mappings", mapBody(r2, "aws/999988887777/iam/user/bob")); r.Code != http.StatusForbidden || r.errCode(t) != "OUT_OF_SCOPE" {
		t.Fatalf("unapproved account = %d %s", r.Code, r.Body)
	}
	if r := admin.post("/api/v1/admin/identity-mappings", mapBody(r2, alice)); r.Code != http.StatusConflict {
		t.Fatalf("principal already mapped = %d %s", r.Code, r.Body)
	}
	m := admin.post("/api/v1/admin/identity-mappings", mapBody(r2, bob))
	if m.Code != http.StatusAccepted || m.json(t)["status"] != "active" {
		t.Fatalf("map = %d %s", m.Code, m.Body)
	}
	if n := e.count(`SELECT count(*) FROM identity_mappings WHERE identity_id = $1 AND provider_principal_id = 'AIDABOB' AND reviewer_id = $2 AND proof_at IS NOT NULL`, r2, e.ids["admin"].IdentityID); n != 1 {
		t.Fatal("mapping row")
	}
	if r := admin.post("/api/v1/admin/identity-mappings", mapBody(r2, alice)); r.Code != http.StatusConflict {
		t.Fatalf("identity already mapped = %d", r.Code)
	}
	if items := admin.get("/api/v1/admin/identity-mappings?provider=aws").json(t)["items"].([]any); len(items) != 2 {
		t.Fatalf("mappings = %v", items)
	}
	if ids := admin.get("/api/v1/admin/identities?email=REQUESTER2").json(t)["items"].([]any); len(ids) != 1 {
		t.Fatalf("identity search = %v", ids)
	}
	id := m.json(t)["entity_id"].(string)
	if r := admin.post("/api/v1/admin/identity-mappings/"+id+"/revoke", `{"reason":"left the team"}`); r.Code != http.StatusAccepted || r.json(t)["status"] != "revoked" {
		t.Fatalf("revoke = %d %s", r.Code, r.Body)
	}
	if r := admin.post("/api/v1/admin/identity-mappings/"+id+"/revoke", `{"reason":"again"}`); r.Code != http.StatusConflict {
		t.Fatalf("second revoke = %d", r.Code)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_type = 'identity_mapping' AND entity_id = $1`, id); n != 2 {
		t.Fatalf("mapping audits = %d", n)
	}
}
