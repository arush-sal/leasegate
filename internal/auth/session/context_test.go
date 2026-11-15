package session_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
)

func TestPrincipalContext(t *testing.T) {
	if _, ok := session.FromContext(context.Background()); ok {
		t.Fatal("empty context has a principal")
	}
	at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	p := session.Principal{SessionID: uuid.New(), IdentityID: uuid.New(), Issuer: "https://dex", Subject: "sub-1",
		Email: "a@example.com", Roles: []domain.Role{domain.RoleRequester, domain.RoleApprover},
		Groups: []string{"group:eng@example.com"}, GroupsVerifiedAt: at}
	got, ok := session.FromContext(session.WithPrincipal(context.Background(), p))
	if !ok || got.IdentityID != p.IdentityID || !slices.Equal(got.Roles, p.Roles) {
		t.Fatalf("FromContext = %+v %v", got, ok)
	}
	if !p.Has(domain.RoleApprover) || p.Has(domain.RoleAdmin) {
		t.Error("Has")
	}
	a := p.Actor()
	if a.GoogleSub != "sub-1" || !slices.Equal(a.Roles, []string{"requester", "approver"}) || !slices.Equal(a.Groups, p.Groups) || !a.GroupsVerifiedAt.Equal(at) {
		t.Errorf("Actor = %+v", a)
	}
}
