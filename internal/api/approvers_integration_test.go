//go:build integration

package api_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/channels"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

// R1: the policy data overlay decides who may approve. A catalog rule
// replaces the global group: only a member of the configured group approves.
func TestPolicyDataApproverGroups(t *testing.T) {
	eng, err := policy.Load(context.Background(), policies.Bundle, 2*time.Second, policy.WithData(policy.Overlay{
		ApproverGroups:          []string{"group:platform-approvers@example.com"},
		ApproverGroupsByCatalog: map[string][]string{"devs": {"group:devs-approvers@example.com"}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(d *api.Deps) {
		d.Authz = &policy.Authorizer{Engine: eng, Guard: d.Authz.(*policy.Authorizer).Guard}
	})
	e.seedAWS()
	core := api.NewCore(e.d)
	ctx := context.Background()
	res, err := core.Submit(ctx, e.ids["requester"], intake("r1-submit"), channels.RequestInput{CatalogID: "devs", Reason: "debug prod"})
	if err != nil || res.RequestID == nil {
		t.Fatalf("submit = %+v, %v", res, err)
	}
	if n := e.count(`SELECT count(*) FROM requests WHERE id = $1 AND required_approvers = '{group:devs-approvers@example.com}'`, *res.RequestID); n != 1 {
		t.Fatal("catalog approver group not stored on the request")
	}
	st, err := core.Status(ctx, e.ids["requester"], *res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	ack := func(id string) string {
		_, err := core.Decide(ctx, e.ids["approver"], intake(id), *res.RequestID, channels.Decision{Approve: true, Version: st.Version})
		if err == nil || !strings.Contains(err.Error(), "sha256:") {
			return ""
		}
		m := err.Error()
		return m[strings.Index(m, "sha256:"):strings.LastIndex(m, ")")]
	}
	digest := ack("r1-probe")
	// The approver role in the global group is not enough: the catalog rule replaced it.
	_, err = core.Decide(ctx, e.ids["approver"], intake("r1-global"), *res.RequestID,
		channels.Decision{Approve: true, Version: st.Version, AcknowledgedReviewDigest: digest})
	chErr(t, err, domain.ErrCodeNotAuthorized)
	devs := e.ids["outsider"] // approver role; now a member of the configured group
	devs.Groups = []string{"group:devs-approvers@example.com"}
	ok, err := core.Decide(ctx, devs, intake("r1-devs"), *res.RequestID,
		channels.Decision{Approve: true, Version: st.Version, AcknowledgedReviewDigest: digest})
	if err != nil || ok.GrantID == nil {
		t.Fatalf("configured group approver: %+v, %v", ok, err)
	}
}
