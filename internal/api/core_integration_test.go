//go:build integration

package api_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/domain"
)

func chErr(t *testing.T, err error, want domain.ErrorCode) {
	t.Helper()
	var ce *channels.Error
	if !errors.As(err, &ce) || ce.Code != want {
		t.Fatalf("err = %v, want channels.Error %s", err, want)
	}
	if strings.Contains(ce.Message, "aws/") || strings.Contains(ce.Message, "policy:") {
		t.Fatalf("channel message leaks internals: %q", ce.Message)
	}
}

func intake(id string) channels.Intake {
	return channels.Intake{Channel: channels.Slack, ExternalEventID: id, IdempotencyKey: "slack:" + id, CorrelationID: "corr-" + id}
}

// Phase 5 Core: a channel request and approval run the portal path with the
// channel's source, external id and audit origin.
func TestCoreSubmitDecideStatus(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	e.d.PublicURL = "https://leasegate.example.com"
	core := api.NewCore(e.d)
	ctx := context.Background()
	in := channels.RequestInput{CatalogID: "devs", Reason: "debug prod"}

	res, err := core.Submit(ctx, e.ids["requester"], intake("trig-1"), in)
	if err != nil || res.Status != "PENDING_APPROVAL" || res.RequestID == nil {
		t.Fatalf("submit = %+v, %v", res, err)
	}
	if again, err := core.Submit(ctx, e.ids["requester"], intake("trig-1"), in); err != nil || again.OperationID != res.OperationID {
		t.Fatalf("replay = %+v, %v", again, err)
	}
	if n := e.count(`SELECT count(*) FROM requests WHERE id = $1 AND source_channel = 'slack' AND external_event_id = 'trig-1'
		AND edge_key = $2 AND approval_expires_at > now() + interval '23 hours'`, *res.RequestID, acctKey+"/iam/group-member/devs/alice"); n != 1 {
		t.Fatal("channel request not stored with its intake, edge and approval deadline")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND origin = 'slack' AND correlation_id = 'corr-trig-1'`, *res.RequestID); n != 1 {
		t.Fatalf("slack audit events = %d", n)
	}

	_, err = core.Submit(ctx, e.ids["auditor"], intake("trig-2"), in)
	chErr(t, err, domain.ErrCodeNotAuthorized)
	_, err = core.Submit(ctx, e.ids["requester"], intake("trig-3"), channels.RequestInput{CatalogID: "nope", Reason: "x"})
	chErr(t, err, domain.ErrCodeInvalidRequest)
	_, err = core.Submit(ctx, e.ids["requester2"], intake("trig-4"), in) // no aws mapping
	chErr(t, err, domain.ErrCodeNotAuthorized)

	st, err := core.Status(ctx, e.ids["requester"], *res.RequestID)
	if err != nil || st.Status != "PENDING_APPROVAL" || st.Link != "https://leasegate.example.com/requests/"+res.RequestID.String() {
		t.Fatalf("status = %+v, %v", st, err)
	}
	_, err = core.Status(ctx, e.ids["requester2"], *res.RequestID)
	chErr(t, err, domain.ErrCodeNotFound)
	_, err = core.Status(ctx, e.ids["requester"], uuid.New())
	chErr(t, err, domain.ErrCodeNotFound)

	// Same guards as the portal: no approver role, self approval, blank reject reason.
	_, err = core.Decide(ctx, e.ids["requester"], intake("act-1"), *res.RequestID, channels.Decision{Approve: true, Version: st.Version})
	chErr(t, err, domain.ErrCodeNotAuthorized)
	_, err = core.Decide(ctx, e.ids["auditor"], intake("act-2"), *res.RequestID, channels.Decision{Approve: true, Version: st.Version})
	chErr(t, err, domain.ErrCodeNotAuthorized)
	_, err = core.Decide(ctx, e.ids["approver"], intake("act-3"), *res.RequestID, channels.Decision{Version: st.Version})
	chErr(t, err, domain.ErrCodeInvalidRequest)
	_, err = core.Decide(ctx, e.ids["approver"], intake("act-4"), *res.RequestID, channels.Decision{Approve: true, Version: st.Version + 5})
	chErr(t, err, domain.ErrCodeConcurrentStateChanged)

	// An IAM review that needs acknowledgment is refused until its digest is acknowledged.
	_, err = core.Decide(ctx, e.ids["approver"], intake("act-5"), *res.RequestID, channels.Decision{Approve: true, Version: st.Version})
	chErr(t, err, domain.ErrCodeBroaderScopeRequiresAck)
	digest := err.(*channels.Error).Message
	digest = digest[strings.Index(digest, "sha256:"):strings.LastIndex(digest, ")")]
	ok, err := core.Decide(ctx, e.ids["approver"], intake("act-6"), *res.RequestID,
		channels.Decision{Approve: true, Version: st.Version, AcknowledgedReviewDigest: digest})
	if err != nil || ok.GrantID == nil || ok.Status != "PLANNED" {
		t.Fatalf("approve = %+v, %v", ok, err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE entity_id = $1 AND action = 'request.approved' AND origin = 'slack'`, *res.RequestID); n != 1 {
		t.Fatal("slack approval not audited with origin slack")
	}
	st, err = core.Status(ctx, e.ids["requester"], *res.RequestID)
	if err != nil || st.GrantID == nil || *st.GrantID != *ok.GrantID || st.GrantState != "PLANNED" {
		t.Fatalf("status after approve = %+v, %v", st, err)
	}
}

// Emergency templates are portal/admin only: a channel cannot request one.
func TestCoreRefusesEmergencyTemplate(t *testing.T) {
	e := newEnv(t)
	e.seedAWS()
	e.d.Catalog = append(e.d.Catalog, api.CatalogItem{ID: "break-glass", Provider: "aws", Title: "BG", TargetKey: devs,
		Entitlement: testCatalog[0].Entitlement, Emergency: true})
	_, err := api.NewCore(e.d).Submit(context.Background(), e.ids["admin"], intake("t"), channels.RequestInput{CatalogID: "break-glass", Reason: "x"})
	chErr(t, err, domain.ErrCodeInvalidRequest)
}

func mustUUID(t *testing.T, s string) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
