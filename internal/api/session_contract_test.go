//go:build integration

package api_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/api"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/storage/postgres/pgtest"
)

// The OpenAPI contract through the real session.Manager (not fakeSessions):
// every non-public operation is 401 without a cookie, and every write is 403
// with a valid session but a missing or wrong CSRF token.
func TestContractThroughRealSessionManager(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Migrated(t)
	st := &postgres.Store{Pool: pool}
	q := db.New(pool)
	id, err := q.UpsertIdentity(ctx, db.UpsertIdentityParams{Issuer: "https://dex.test", Subject: "sub-contract",
		ConnectorID: "google", Email: "contract@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	pol := authpolicy.New(authpolicy.Config{CacheTTL: time.Hour}, &authpolicy.FakeGroupVerifier{})
	m := session.NewManager(st, nil, pol, session.Config{IdleTTL: time.Hour, AbsoluteTTL: time.Hour},
		&url.URL{Scheme: "https", Host: "example.com"}, nil, nil)
	tok, csrf, err := m.Issue(ctx, q, id.ID, authpolicy.Decision{Allowed: true, Requester: true, Approver: true, Admin: true, Auditor: true, VerifiedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	h := publicHandler(api.Deps{Store: st, Sessions: m, WritesPerMinute: 1000})
	anon, user := client{t: t, h: h}, client{t: t, h: h, cookie: tok}
	if r := user.do(http.MethodGet, "/api/v1/me", "", nil); r.Code != http.StatusOK || r.json(t)["csrf_token"] != csrf {
		t.Fatalf("issued session not accepted: %d %s", r.Code, r.Body)
	}
	for _, op := range loadSpec(t) {
		if op.public {
			continue
		}
		p := concrete(op.path)
		if r := anon.do(op.method, p, "{}", nil); r.Code != http.StatusUnauthorized || r.errCode(t) != "NOT_AUTHORIZED" {
			t.Errorf("%s %s without cookie = %d %s, want 401 NOT_AUTHORIZED", op.method, op.path, r.Code, r.Body)
		}
		if op.method == http.MethodGet || op.integration {
			continue
		}
		for name, tok := range map[string]string{"missing": "", "wrong": csrf + "x"} {
			if r := user.do(op.method, p, "{}", map[string]string{"X-CSRF-Token": tok}); r.Code != http.StatusForbidden || r.errCode(t) != "NOT_AUTHORIZED" {
				t.Errorf("%s %s with %s CSRF = %d %s, want 403 NOT_AUTHORIZED", op.method, op.path, name, r.Code, r.Body)
			}
		}
	}
}
