package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/google/uuid"
)

type fakeIdentityEmails struct {
	calls int
	ids   []uuid.UUID
	rows  []db.IdentityEmailsByIDsRow
	err   error
}

func (f *fakeIdentityEmails) IdentityEmailsByIDs(_ context.Context, ids []uuid.UUID) ([]db.IdentityEmailsByIDsRow, error) {
	f.calls++
	f.ids = ids
	return f.rows, f.err
}

func TestEnrichIdentityEmails(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	reqs := []requestView{{RequesterID: a, BeneficiaryID: b, Approval: &approvalView{ApproverID: a}}}
	grants := []grantView{{EarlyRevokedBy: &a}, {}}
	events := []auditView{{ActorID: &b}, {}}
	q := &fakeIdentityEmails{rows: []db.IdentityEmailsByIDsRow{{ID: a, Email: "alice@example.com"}}}
	if err := enrichIdentityEmails(context.Background(), q, reqs, grants, events); err != nil {
		t.Fatal(err)
	}
	if q.calls != 1 || len(q.ids) != 2 {
		t.Fatalf("lookup calls=%d ids=%v", q.calls, q.ids)
	}
	if reqs[0].RequesterEmail != "alice@example.com" || reqs[0].Approval.ApproverEmail != "alice@example.com" || grants[0].EarlyRevokedByEmail != "alice@example.com" {
		t.Fatal("emails were not enriched")
	}
	if reqs[0].BeneficiaryEmail != "" || events[0].ActorEmail != "" || grants[1].EarlyRevokedByEmail != "" {
		t.Fatal("missing identities must remain absent")
	}
	q.rows = []db.IdentityEmailsByIDsRow{{ID: b, Email: "bob@example.com"}}
	if err := enrichIdentityEmails(context.Background(), q, nil, nil, events); err != nil {
		t.Fatal(err)
	}
	if events[0].ActorEmail != "bob@example.com" {
		t.Fatal("audit email missing")
	}
}

func TestEnrichIdentityEmailsEmptyAndError(t *testing.T) {
	q := &fakeIdentityEmails{err: errors.New("lookup failed")}
	if err := enrichIdentityEmails(context.Background(), q, nil, []grantView{{}}, []auditView{{}}); err != nil || q.calls != 0 {
		t.Fatalf("empty lookup: calls=%d err=%v", q.calls, err)
	}
	if err := enrichIdentityEmails(context.Background(), q, []requestView{{RequesterID: uuid.New()}}, nil, nil); !errors.Is(err, q.err) {
		t.Fatalf("lookup error=%v", err)
	}
}

func TestSnapshotViewsOmitEmails(t *testing.T) {
	for _, v := range []any{viewRequest(db.Request{}), viewApproval(db.Approval{}), viewGrant(db.Grant{}), viewAudit(db.AuditEvent{})} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "_email") {
			t.Fatalf("snapshot contains email: %s", raw)
		}
	}
}
