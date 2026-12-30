package api

import (
	"encoding/json/jsontext"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

type requestView struct {
	RequesterEmail    string            `json:"requester_email,omitempty"`
	BeneficiaryEmail  string            `json:"beneficiary_email,omitempty"`
	GitHubReview      *githubReview     `json:"github_review,omitempty"`
	ID                uuid.UUID         `json:"id"`
	Version           int32             `json:"version"`
	RequesterID       uuid.UUID         `json:"requester_id"`
	BeneficiaryID     uuid.UUID         `json:"beneficiary_id"`
	SourceChannel     string            `json:"source_channel"`
	Provider          string            `json:"provider"`
	EdgeKey           string            `json:"edge_key"`
	Entitlement       jsontext.Value    `json:"entitlement"`
	DurationSeconds   int64             `json:"duration_seconds"`
	Reason            string            `json:"reason"`
	Emergency         bool              `json:"emergency"`
	Status            string            `json:"status"`
	StatusReason      *string           `json:"status_reason,omitempty"`
	RequiredApprovers []string          `json:"required_approvers"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
	Approval          *approvalView     `json:"approval,omitempty"`
	GrantID           *uuid.UUID        `json:"grant_id,omitempty"`
	IAMReview         *iampolicy.Review `json:"iam_review,omitempty"`          // provider aws (single-request read)
	EKSReview         *eksReview        `json:"eks_review,omitempty"`          // provider eks (single-request read)
	ApprovalExpiresAt *time.Time        `json:"approval_expires_at,omitempty"` // FLOW-002 deadline while PENDING_APPROVAL
	ExtendsGrantID    *uuid.UUID        `json:"extends_grant_id,omitempty"`    // FLOW-003 extension of this grant
	TemplateID        *string           `json:"template_id,omitempty"`         // FLOW-004 emergency template
}

type approvalView struct {
	ApproverEmail           string    `json:"approver_email,omitempty"`
	Decision                string    `json:"decision"`
	ApproverID              uuid.UUID `json:"approver_id"`
	ApprovedDurationSeconds *int64    `json:"approved_duration_seconds,omitempty"`
	RejectionReason         *string   `json:"rejection_reason,omitempty"`
	PolicyRevision          string    `json:"policy_revision"`
	DecidedAt               time.Time `json:"decided_at"`
	IAMReviewDigest         *string   `json:"iam_review_digest,omitempty"`
	BroaderScopeAcked       bool      `json:"broader_scope_acknowledged"`
}

func viewRequest(r db.Request) requestView {
	return requestView{"", "", nil, r.ID, r.Version, r.RequesterID, r.BeneficiaryID, r.SourceChannel, r.Provider, r.EdgeKey,
		jsontext.Value(r.Entitlement), r.DurationSeconds, r.Reason, r.Emergency, r.Status, r.StatusReason,
		nonNil(r.RequiredApprovers), r.CreatedAt, r.UpdatedAt, nil, nil, nil, nil, r.ApprovalExpiresAt, r.ExtendsGrantID, r.TemplateID}
}

func viewApproval(a db.Approval) *approvalView {
	return &approvalView{"", a.Decision, a.ApproverID, a.ApprovedDurationSeconds, a.RejectionReason, a.PolicyRevision, a.DecidedAt,
		a.IamReviewDigest, a.BroaderScopeAcknowledged}
}

type grantView struct {
	EarlyRevokedByEmail     string         `json:"early_revoked_by_email,omitempty"`
	InvitationDeadline      *time.Time     `json:"invitation_deadline,omitempty"`
	ID                      uuid.UUID      `json:"id"`
	RequestID               uuid.UUID      `json:"request_id"`
	Version                 int32          `json:"version"`
	State                   string         `json:"state"`
	ReasonCode              *string        `json:"reason_code,omitempty"`
	Provider                string         `json:"provider"`
	EdgeKey                 string         `json:"edge_key"`
	Entitlement             jsontext.Value `json:"entitlement"`
	ApprovedDurationSeconds int64          `json:"approved_duration_seconds"`
	Emergency               bool           `json:"emergency"`
	ActivatedAt             *time.Time     `json:"activated_at,omitempty"`
	ExpiresAt               *time.Time     `json:"expires_at,omitempty"`
	EarlyRevokedAt          *time.Time     `json:"early_revoked_at,omitempty"`
	EarlyRevokedBy          *uuid.UUID     `json:"early_revoked_by,omitempty"`
	EarlyRevokeReason       *string        `json:"early_revoke_reason,omitempty"`
	RevokeVerifiedAt        *time.Time     `json:"revoke_verified_at,omitempty"`
	OverdueAt               *time.Time     `json:"overdue_at,omitempty"`
	CreatedAt               time.Time      `json:"created_at"`
	UpdatedAt               time.Time      `json:"updated_at"`
	ResidualExposure        *residualView  `json:"residual_exposure,omitempty"` // provider aws
	RevokeHeld              bool           `json:"revoke_held,omitempty"`       // GET /grants/{id}, admins: an operator must retry or force
}

func viewGrant(g db.Grant) grantView {
	return grantView{"", nil, g.ID, g.RequestID, g.Version, g.State, g.ReasonCode, g.Provider, g.EdgeKey, jsontext.Value(g.Entitlement),
		g.ApprovedDurationSeconds, g.Emergency, g.ActivatedAt, g.ExpiresAt, g.EarlyRevokedAt, g.EarlyRevokedBy,
		g.EarlyRevokeReason, g.RevokeVerifiedAt, g.OverdueAt, g.CreatedAt, g.UpdatedAt, nil, false}
}

type auditView struct {
	ActorEmail    string         `json:"actor_email,omitempty"`
	ID            uuid.UUID      `json:"id"`
	EntityType    string         `json:"entity_type"`
	EntityID      uuid.UUID      `json:"entity_id"`
	Seq           int64          `json:"seq"`
	ActorID       *uuid.UUID     `json:"actor_id,omitempty"`
	ActorKind     string         `json:"actor_kind"`
	Origin        string         `json:"origin"`
	Action        string         `json:"action"`
	Reason        string         `json:"reason"`
	Payload       jsontext.Value `json:"payload"`
	DecisionID    *uuid.UUID     `json:"decision_id,omitempty"`
	CorrelationID string         `json:"correlation_id"`
	PrevHash      string         `json:"prev_hash"`
	Hash          string         `json:"hash"`
	OccurredAt    time.Time      `json:"occurred_at"`
}

func viewAudit(e db.AuditEvent) auditView {
	return auditView{"", e.ID, e.EntityType, e.EntityID, e.Seq, e.ActorID, e.ActorKind, e.Origin, e.Action, e.Reason,
		jsontext.Value(e.Payload), e.DecisionID, e.CorrelationID, e.PrevHash, e.Hash, e.OccurredAt}
}

// page is a cursor-paged list. NextCursor is the last id when the page is full.
type page[T any] struct {
	Items      []T        `json:"items"`
	NextCursor *uuid.UUID `json:"next_cursor"`
}

func newPage[T, R any](rows []R, limit int32, view func(R) T, id func(R) uuid.UUID) page[T] {
	p := page[T]{Items: make([]T, 0, len(rows))}
	for _, r := range rows {
		p.Items = append(p.Items, view(r))
	}
	if len(rows) > 0 && int32(len(rows)) == limit { //nolint:gosec // G115: len <= limit <= 200
		last := id(rows[len(rows)-1])
		p.NextCursor = &last
	}
	return p
}

// paging parses ?limit (1..200, default 50) and ?before (uuid cursor).
func paging(r *http.Request) (int32, *uuid.UUID, error) {
	limit := int32(50)
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 1 || n > 200 {
			return 0, nil, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "limit must be 1..200")
		}
		limit = int32(n)
	}
	var before *uuid.UUID
	if v := r.URL.Query().Get("before"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			return 0, nil, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "before must be a UUID cursor")
		}
		before = &id
	}
	return limit, before, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
