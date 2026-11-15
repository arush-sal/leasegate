// Package iampolicy is LeaseGate's static IAM policy analysis (IAM-002,
// IAM-003, spec 4.4, 9.2.3): strict parsing of identity-policy JSON, an
// action/resource wildcard summary, broader-than-requested detection, read-only
// trust analysis and an advisory simulator hook. It never calls AWS and is not
// proof of least privilege: anything it cannot decide is UNVERIFIED_SCOPE and
// needs explicit approver acknowledgment. It imports no AWS SDK.
//
// Phase 2 contract: the signatures below are frozen for workstreams A (owner,
// implements), B (API/policy) and C (UI via OpenAPI). The stub fails closed.
package iampolicy

import (
	"context"
	"errors"
)

// AnalyzerVersion is part of every Analysis digest: a new analyzer invalidates
// earlier acknowledgments instead of silently reusing them.
const AnalyzerVersion = "0-stub"

// MaxDocumentChars is the AWS customer managed policy limit (non-whitespace characters).
const MaxDocumentChars = 6144

// Errors.
var (
	ErrInvalidDocument = errors.New("iampolicy: invalid policy document")
	ErrNotImplemented  = errors.New("iampolicy: not implemented")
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
	_ = doc // stub
	return Document{}, ErrNotImplemented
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
	_ = req // stub
	return Analysis{AnalyzerVersion: AnalyzerVersion, DocumentHash: d.Hash, RequiresAck: true,
		Warnings: []Warning{{Code: WarnUnverifiedScope, Statement: -1, Detail: "analyzer not implemented"}}}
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
	_, _, _, _ = ctx, s, d, a // stub
	return []Warning{{Code: WarnSimulatorUnavailable, Statement: -1, Detail: "simulator not implemented"}}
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
	_, _, _, _ = trustDoc, accountID, principalARN, principalUniqueID // stub
	return Trust{Verdict: TrustUnverified, Detail: "trust analysis not implemented"}, ErrNotImplemented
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
