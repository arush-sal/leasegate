// Package iampolicy is LeaseGate's static IAM policy analysis (IAM-002,
// IAM-003, spec 4.4, 9.2.3): strict parsing of identity-policy JSON, an
// action/resource wildcard summary, broader-than-requested detection, read-only
// trust analysis and an advisory simulator hook. It never calls AWS and is not
// proof of least privilege: anything it cannot decide is UNVERIFIED_SCOPE and
// needs explicit approver acknowledgment. It imports no AWS SDK.
//
// The signatures are the frozen Phase 2 contract for workstreams A (owner),
// B (API/policy) and C (UI via OpenAPI).
package iampolicy

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// AnalyzerVersion is part of every Analysis digest: a new analyzer invalidates
// earlier acknowledgments instead of silently reusing them.
const AnalyzerVersion = "1"

// MaxDocumentChars is the AWS customer managed policy limit (non-whitespace characters).
const MaxDocumentChars = 6144

// Errors.
var (
	ErrInvalidDocument = errors.New("iampolicy: invalid policy document")
)

// Statement is one parsed statement; single-string forms are normalized to slices.
type Statement struct {
	Sid           string   `json:"sid,omitzero"`
	Effect        string   `json:"effect"` // Allow | Deny
	Actions       []string `json:"actions,omitzero"`
	NotActions    []string `json:"not_actions,omitzero"`
	Resources     []string `json:"resources,omitzero"`
	NotResources  []string `json:"not_resources,omitzero"`
	HasConditions bool     `json:"has_conditions"`
}

// Document is a parsed identity-based policy (a Principal element is rejected).
type Document struct {
	Version    string      `json:"version"`
	Statements []Statement `json:"statements"`
	Canonical  string      `json:"-"`    // deterministic compact JSON of the source document
	Hash       string      `json:"hash"` // "sha256:<hex>" over Canonical
}

// Parse strictly parses an identity-policy document: valid JSON, Version
// 2012-10-17, at most MaxDocumentChars non-whitespace characters, no
// Principal/NotPrincipal, Effect Allow|Deny, Action xor NotAction, Resource xor
// NotResource. Errors wrap ErrInvalidDocument.
func Parse(doc string) (Document, error) {
	stmts, canonical, err := parse(doc, false)
	if err != nil {
		return Document{}, err
	}
	d := Document{Version: version, Canonical: canonical, Hash: hashOf(canonical)}
	for _, r := range stmts {
		d.Statements = append(d.Statements, r.Statement)
	}
	return d, nil
}

// WarningCode classifies an analysis finding.
type WarningCode string

// Warning codes. Every code except DENY_STATEMENT and the simulator codes sets
// Analysis.RequiresAck.
const (
	WarnWildcardAction       WarningCode = "WILDCARD_ACTION"
	WarnWildcardResource     WarningCode = "WILDCARD_RESOURCE"
	WarnNotAction            WarningCode = "NOT_ACTION"
	WarnNotResource          WarningCode = "NOT_RESOURCE"
	WarnConditionUnverified  WarningCode = "CONDITION_UNVERIFIED"
	WarnBroaderThanRequested WarningCode = "BROADER_THAN_REQUESTED"
	WarnPrivilegeEscalation  WarningCode = "PRIVILEGE_ESCALATION"
	WarnUnverifiedScope      WarningCode = "UNVERIFIED_SCOPE"
	WarnDenyStatement        WarningCode = "DENY_STATEMENT"
	WarnSimulatorDenied      WarningCode = "SIMULATOR_DENIED"
	WarnSimulatorUnavailable WarningCode = "SIMULATOR_UNAVAILABLE"
)

// Warning is one finding. Statement is the statement index, -1 for the whole document.
type Warning struct {
	Code      WarningCode `json:"code"`
	Statement int         `json:"statement"`
	Detail    string      `json:"detail"`
}

// ServiceSummary groups the Allow action patterns of one service prefix ("*" for a bare "*").
type ServiceSummary struct {
	Service  string   `json:"service"`
	Actions  []string `json:"actions"`  // lower-cased, sorted, de-duplicated, as written (no catalog expansion)
	Wildcard bool     `json:"wildcard"` // any pattern contains * or ?
}

// Requested is the guided-builder intent (domain.IAMEntitlement) an existing
// policy is compared against; nil skips BROADER_THAN_REQUESTED.
type Requested struct {
	Actions, Resources []string
}

// Analysis is deterministic for a (Document, Requested, AnalyzerVersion).
type Analysis struct {
	AnalyzerVersion string           `json:"analyzer_version"`
	DocumentHash    string           `json:"document_hash"`
	Services        []ServiceSummary `json:"services"`
	Resources       []string         `json:"resources"` // Allow resources, sorted, de-duplicated
	Warnings        []Warning        `json:"warnings"`
	RequiresAck     bool             `json:"requires_ack"`
	Digest          string           `json:"digest"` // "sha256:<hex>" over the analysis with Digest empty
}

// Analyze summarizes d and flags broader or uncertain scope.
func Analyze(d Document, req *Requested) Analysis {
	a := Analysis{AnalyzerVersion: AnalyzerVersion, DocumentHash: d.Hash, Services: []ServiceSummary{}, Resources: []string{},
		Warnings: []Warning{}}
	if len(d.Statements) == 0 {
		a.Warnings = append(a.Warnings, Warning{Code: WarnUnverifiedScope, Statement: -1, Detail: "no parsed policy statements"})
	}
	services := map[string]*ServiceSummary{}
	for i, s := range d.Statements {
		warn := func(c WarningCode, format string, args ...any) {
			a.Warnings = append(a.Warnings, Warning{Code: c, Statement: i, Detail: fmt.Sprintf(format, args...)})
		}
		if s.Effect != "Allow" {
			warn(WarnDenyStatement, "explicit deny (advisory; never widens access)")
			continue
		}
		for _, act := range s.Actions {
			act = strings.ToLower(act)
			svc, _, ok := strings.Cut(act, ":")
			if !ok {
				svc = "*"
			}
			if services[svc] == nil {
				services[svc] = &ServiceSummary{Service: svc}
			}
			services[svc].Actions = append(services[svc].Actions, act)
			services[svc].Wildcard = services[svc].Wildcard || wild(act)
		}
		a.Resources = append(a.Resources, s.Resources...)
		if len(s.NotActions) > 0 {
			warn(WarnNotAction, "NotAction allows every action except %v", s.NotActions)
		}
		if len(s.NotResources) > 0 {
			warn(WarnNotResource, "NotResource allows every resource except %v", s.NotResources)
		}
		if w := slices.IndexFunc(s.Actions, wild); w >= 0 {
			warn(WarnWildcardAction, "action %q has a wildcard", s.Actions[w])
		}
		if w := slices.IndexFunc(s.Resources, wild); w >= 0 {
			warn(WarnWildcardResource, "resource %q has a wildcard", s.Resources[w])
		}
		if s.HasConditions {
			warn(WarnConditionUnverified, "conditions are not evaluated by static analysis")
		}
		if req != nil {
			if what := broader(s, req); what != "" {
				warn(WarnBroaderThanRequested, "%s not within the requested scope", what)
			}
		}
		if e := escalation(s); e != "" {
			warn(WarnPrivilegeEscalation, "allows %s", e)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(services)) {
		sv := services[k]
		slices.Sort(sv.Actions)
		sv.Actions = slices.Compact(sv.Actions)
		a.Services = append(a.Services, *sv)
	}
	slices.Sort(a.Resources)
	a.Resources = slices.Compact(a.Resources)
	for _, w := range a.Warnings {
		a.RequiresAck = a.RequiresAck || w.Code != WarnDenyStatement
	}
	a.Digest = digest(a)
	return a
}

// privilegeEscalation are actions that let a principal widen its own access
// (lower case). Not exhaustive: the analysis is advisory (spec 9.2.3).
var privilegeEscalation = []string{"iam:attachuserpolicy", "iam:attachgrouppolicy", "iam:attachrolepolicy",
	"iam:putuserpolicy", "iam:putgrouppolicy", "iam:putrolepolicy", "iam:createpolicyversion", "iam:setdefaultpolicyversion",
	"iam:passrole", "iam:createaccesskey", "iam:createloginprofile", "iam:updateloginprofile", "iam:addusertogroup",
	"iam:updateassumerolepolicy", "iam:putuserpermissionsboundary", "iam:deleteuserpermissionsboundary",
	"iam:putrolepermissionsboundary", "iam:deleterolepermissionsboundary"}

func coveredBy(patterns []string, s string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return covers(strings.ToLower(p), s) })
}

func escalation(s Statement) string {
	for _, e := range privilegeEscalation {
		if (len(s.Actions) > 0 && coveredBy(s.Actions, e)) || (len(s.NotActions) > 0 && !coveredBy(s.NotActions, e)) {
			return e
		}
	}
	return ""
}

// broader names the first part of s not provably within req ("" when all is).
func broader(s Statement, req *Requested) string {
	switch {
	case len(s.NotActions) > 0:
		return "NotAction"
	case len(s.NotResources) > 0:
		return "NotResource"
	}
	for _, act := range s.Actions {
		if !coveredBy(req.Actions, strings.ToLower(act)) {
			return fmt.Sprintf("action %q", act)
		}
	}
	for _, r := range s.Resources {
		if !slices.ContainsFunc(req.Resources, func(q string) bool { return covers(q, r) }) {
			return fmt.Sprintf("resource %q", r)
		}
	}
	return ""
}

// digest is "sha256:<hex>" over v's deterministic JSON; callers clear their
// own Digest field first.
func digest(v any) string {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		panic(fmt.Sprintf("iampolicy: digest: %v", err)) // plain data types: cannot fail
	}
	return hashOf(string(b))
}

// SimulationResult is one advisory simulator answer (SimulateCustomPolicy).
type SimulationResult struct {
	Action, Resource string
	Decision         string // allowed | explicitDeny | implicitDeny
}

// Simulator is the advisory AWS simulator hook (matrix I11). The awsiam
// adapter implements it; tests use fakes. Results are never proof.
type Simulator interface {
	SimulateCustomPolicy(ctx context.Context, document string, actions, resources []string) ([]SimulationResult, error)
}

// Simulate returns advisory warnings: SIMULATOR_UNAVAILABLE when s is nil or
// fails, SIMULATOR_DENIED for summarized actions the simulator denies. It
// never clears a.RequiresAck and is not part of a.Digest.
func Simulate(ctx context.Context, s Simulator, d Document, a Analysis) []Warning {
	var actions []string
	for _, sv := range a.Services {
		for _, act := range sv.Actions {
			if !wild(act) {
				actions = append(actions, act)
			}
		}
	}
	unavailable := func(why string) []Warning {
		return []Warning{{Code: WarnSimulatorUnavailable, Statement: -1, Detail: why}}
	}
	switch {
	case s == nil:
		return unavailable("no simulator configured")
	case len(actions) == 0:
		return unavailable("no concrete actions to simulate")
	}
	res, err := s.SimulateCustomPolicy(ctx, d.Canonical, actions, a.Resources)
	if err != nil {
		return unavailable(err.Error())
	}
	var out []Warning
	for _, r := range res {
		if r.Decision != "allowed" {
			out = append(out, Warning{Code: WarnSimulatorDenied, Statement: -1,
				Detail: fmt.Sprintf("%s on %s: %s", r.Action, r.Resource, r.Decision)})
		}
	}
	return out
}

// TrustVerdict is the read-only role trust outcome (spec 4.4, matrix I7). The
// broker never edits a trust policy.
type TrustVerdict string

// Trust verdicts.
const (
	// TrustDelegatesToAccount: trust allows the account root, so an identity
	// policy allowing sts:AssumeRole makes the principal eligible.
	TrustDelegatesToAccount TrustVerdict = "DELEGATES_TO_ACCOUNT"
	// TrustNamesPrincipal: trust names the principal directly; access already
	// exists (observed, never owned): ALREADY_HAS_ACCESS.
	TrustNamesPrincipal TrustVerdict = "NAMES_PRINCIPAL"
	// TrustRejects: no statement admits the principal (T-06): block.
	TrustRejects TrustVerdict = "REJECTS"
	// TrustUnverified: conditions, NotPrincipal or anything undecidable: block.
	TrustUnverified TrustVerdict = "UNVERIFIED"
	// TrustOutOfScope: service-linked or other-account-only trust (IAM-006).
	TrustOutOfScope TrustVerdict = "OUT_OF_SCOPE"
)

// Trust is the trust analysis result.
type Trust struct {
	Verdict TrustVerdict `json:"verdict"`
	Detail  string       `json:"detail"`
}

// AnalyzeTrust classifies a role trust policy (URL-decoded JSON) for
// principalARN/principalUniqueID in accountID. Trust stores principal IDs, so
// both forms are matched (matrix A5).
func AnalyzeTrust(trustDoc, accountID, principalARN, principalUniqueID string) (Trust, error) {
	stmts, _, err := parse(trustDoc, true)
	if err != nil {
		return Trust{Verdict: TrustUnverified, Detail: "trust policy not parsable"}, err
	}
	root := "arn:aws:iam::" + accountID + ":root"
	var names, delegates, conditional, local, external bool
	for i, s := range stmts {
		switch {
		case s.Effect != "Allow":
			return Trust{Verdict: TrustUnverified, Detail: fmt.Sprintf("statement %d: explicit deny is not evaluated", i)}, nil
		case len(s.notPrincipal) > 0:
			return Trust{Verdict: TrustUnverified, Detail: fmt.Sprintf("statement %d: NotPrincipal is not evaluated", i)}, nil
		case len(s.NotActions) > 0:
			return Trust{Verdict: TrustUnverified, Detail: fmt.Sprintf("statement %d: NotAction is not evaluated", i)}, nil
		}
		aws, other, err := principals(s.principal)
		if err != nil {
			return Trust{Verdict: TrustUnverified, Detail: fmt.Sprintf("statement %d: %v", i, err)}, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
		}
		assume := coveredBy(s.Actions, "sts:assumerole")
		external = external || other
		for _, p := range aws {
			// Unique IDs (AIDA..., AROA...) carry no account; counted as local.
			sameAcct := p == accountID || strings.HasPrefix(p, "arn:aws:iam::"+accountID+":") || !strings.Contains(p, ":")
			admits := false
			switch {
			case !assume:
				local, external = local || sameAcct, external || !sameAcct
			case p == "*":
				return Trust{Verdict: TrustUnverified, Detail: fmt.Sprintf("statement %d: wildcard principal", i)}, nil
			case p == principalARN || p == principalUniqueID:
				admits, names = true, names || !s.HasConditions
			case p == root || p == accountID:
				admits, delegates = true, delegates || !s.HasConditions
			case sameAcct:
				local = true
			default:
				external = true
			}
			conditional = conditional || (admits && s.HasConditions)
		}
	}
	switch {
	case names:
		return Trust{Verdict: TrustNamesPrincipal, Detail: "trust names the principal directly: access exists without any identity policy"}, nil
	case conditional:
		return Trust{Verdict: TrustUnverified, Detail: "trust admits the principal only under conditions that are not evaluated"}, nil
	case delegates:
		return Trust{Verdict: TrustDelegatesToAccount, Detail: "trust delegates to the account: an identity policy allowing sts:AssumeRole is required"}, nil
	case external && !local:
		return Trust{Verdict: TrustOutOfScope, Detail: "trust admits only other accounts, services or federated principals"}, nil
	}
	return Trust{Verdict: TrustRejects, Detail: "no trust statement admits the principal"}, nil
}

// principals splits a trust Principal into its AWS entries and whether it has
// any other principal type (Service, Federated, CanonicalUser).
func principals(v jsontext.Value) (aws []string, other bool, err error) {
	if v.Kind() == '"' {
		l, err := stringList("Principal", v)
		return l, false, err
	}
	var m map[string]jsontext.Value
	if err := json.Unmarshal(v, &m); err != nil || len(m) == 0 {
		return nil, false, errors.New("element Principal must be \"*\" or a non-empty object")
	}
	for k, pv := range m {
		l, err := stringList("Principal."+k, pv)
		if err != nil {
			return nil, false, err
		}
		if k == "AWS" {
			aws = l
		} else {
			other = true
		}
	}
	return aws, other, nil
}

// Change is one exact provider change a grant makes, shown to the approver.
type Change struct {
	Operation      string `json:"operation"` // ATTACH_USER_POLICY | ADD_USER_TO_GROUP | CREATE_AND_ATTACH_POLICY
	PrincipalKey   string `json:"principal_key"`
	TargetKey      string `json:"target_key"`               // policy, group or role key
	PolicyDocument string `json:"policy_document,omitzero"` // CREATE_AND_ATTACH_POLICY only (canonical JSON)
}

// SourceAnalysis is the analysis of one policy the grant would confer
// (the attached policy, the custom document, or each policy of the group).
type SourceAnalysis struct {
	SourceKey string   `json:"source_key"` // resource key; group inline policies: "<group key>#inline/<name>"
	Analysis  Analysis `json:"analysis"`
}

// Residual is the estimated exposure left after a verified revoke (IAM-005, T-08).
type Residual struct {
	Kind       string `json:"kind"`        // STS_SESSION | PROPAGATION
	MaxSeconds int64  `json:"max_seconds"` // STS_SESSION: sessions issued before revoke may live this long
	Note       string `json:"note"`
}

// Residual kinds.
const (
	ResidualSTSSession  = "STS_SESSION"
	ResidualPropagation = "PROPAGATION"
)

// MaxSTSSessionSeconds is the AWS role MaxSessionDuration ceiling (12 h).
const MaxSTSSessionSeconds = 43200

// Review is what the approver acknowledges and the worker re-derives at
// preflight from live readback: equal Digest means unchanged evidence.
// Built by awsiam.BuildReview.
type Review struct {
	Changes     []Change         `json:"changes"`
	Analyses    []SourceAnalysis `json:"analyses"`
	Trust       *Trust           `json:"trust,omitzero"` // iam_role_assume only
	Residual    Residual         `json:"residual"`
	RequiresAck bool             `json:"requires_ack"` // any analysis requires it, or trust is not DELEGATES_TO_ACCOUNT
	Digest      string           `json:"digest"`       // "sha256:<hex>" over the review with Digest empty
}
