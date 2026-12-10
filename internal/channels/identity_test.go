package channels

import (
	"context"
	"errors"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"testing"
	"time"
)

type identityQuery struct {
	id  db.Identity
	err error
}

func (q identityQuery) ChannelIdentity(context.Context, db.ChannelIdentityParams) (db.Identity, error) {
	return q.id, q.err
}
func TestResolveFreshIdentity(t *testing.T) {
	cfg := config.Config{}
	cfg.Auth.AllowedDomains = []string{"example.com"}
	cfg.Auth.AllowedConnectors = []string{"google"}
	cfg.Auth.ApproverGroups = []string{"approvers@example.com"}
	gv := &authpolicy.FakeGroupVerifier{Members: map[string]bool{"approvers@example.com|a@example.com": true}}
	q := identityQuery{id: db.Identity{ID: uuid.New(), Status: "active", Email: "a@example.com", ConnectorID: "google", Subject: "trusted"}}
	ids := NewIdentities(q, cfg, gv)
	p, err := ids.Resolve(context.Background(), Slack, "T1:U1")
	if err != nil || !p.Has(domain.RoleApprover) || time.Since(p.GroupsVerifiedAt) > time.Second {
		t.Fatalf("principal=%+v err=%v", p, err)
	}
	gv.Members["approvers@example.com|a@example.com"] = false
	if _, err := ids.Resolve(context.Background(), Slack, "T1:U1"); !errors.Is(err, ErrUnlinked) {
		t.Fatalf("removed role: %v", err)
	}
	q.id.Status = "disabled"
	if _, err := NewIdentities(q, cfg, gv).Resolve(context.Background(), Slack, "T1:U1"); !errors.Is(err, ErrUnlinked) {
		t.Fatal(err)
	}
	q.err = pgx.ErrNoRows
	if _, err := NewIdentities(q, cfg, gv).Resolve(context.Background(), Jira, "unknown"); !errors.Is(err, ErrUnlinked) {
		t.Fatal(err)
	}
}

// Google mode, hosted-domain rules on: no connector is stored; the stored verified hd decides.
func TestResolveGoogleMode(t *testing.T) {
	cfg := config.Config{}
	cfg.OIDC.Mode, cfg.OIDC.RequireHostedDomain = config.OIDCModeGoogle, true
	cfg.Auth.AllowedDomains = []string{"example.com"}
	cfg.Auth.AllowedUsers = []string{"a@example.com"}
	hd := "example.com"
	q := identityQuery{id: db.Identity{ID: uuid.New(), Status: "active", Email: "a@example.com", Subject: "107740", VerifiedDomain: &hd}}
	if _, err := NewIdentities(q, cfg, &authpolicy.FakeGroupVerifier{}).Resolve(context.Background(), Slack, "T1:U1"); err != nil {
		t.Fatalf("hd identity: %v", err)
	}
	q.id.VerifiedDomain = nil
	if _, err := NewIdentities(q, cfg, &authpolicy.FakeGroupVerifier{}).Resolve(context.Background(), Slack, "T1:U1"); !errors.Is(err, ErrUnlinked) {
		t.Fatalf("allowed-domain email without hd must not resolve: %v", err)
	}
}
