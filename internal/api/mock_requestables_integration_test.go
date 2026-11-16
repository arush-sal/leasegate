//go:build integration

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

type requestables struct {
	PrincipalKey string `json:"principal_key"`
	Items        []struct {
		EdgeKey               string `json:"edge_key"`
		Name, State, Provider string
		Entitlement           struct{ Kind, Permission string }
	} `json:"items"`
}

// The make dev seed gives alice and bob their own mock principal with an eligible, a protected and an unreviewed edge;
// GET /mock/requestables lists the caller's (or, for an admin, a beneficiary's) and the UI requests them as is.
func TestMockRequestablesFromDevSeed(t *testing.T) {
	e := newEnv(t, func(d *api.Deps) { d.ProvidersMode = "mock" })
	seed, err := os.ReadFile("../../tests/fixtures/dev/seed.sql")
	if err != nil {
		t.Fatal(err)
	}
	e.exec(string(seed))
	ident, err := db.New(e.pool).UpsertIdentity(context.Background(), db.UpsertIdentityParams{Issuer: "https://dex.test",
		Subject: "sub-bob", ConnectorID: "local", Email: "bob@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	e.ids["bob"] = session.Principal{SessionID: uuid.New(), IdentityID: ident.ID, Issuer: ident.Issuer, Subject: ident.Subject,
		Email: ident.Email, Roles: []domain.Role{domain.RoleRequester}, GroupsVerifiedAt: time.Now()}

	r := e.as("bob").get("/api/v1/mock/requestables")
	if r.Code != http.StatusOK {
		t.Fatalf("requestables = %d %s", r.Code, r.Body)
	}
	var got requestables
	if err := json.Unmarshal(r.Body, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"mock:edge/bob-dev:dev-readers": "eligible", "mock:edge/bob-dev:prod-admins": "protected",
		"mock:edge/bob-dev:unreviewed": "unreviewed"}
	if got.PrincipalKey != "mock:resource/bob-dev" || len(got.Items) != len(want) {
		t.Fatalf("requestables = %s", r.Body)
	}
	for _, it := range got.Items {
		if want[it.EdgeKey] != it.State || it.Provider != "mock" || it.Entitlement.Kind != "mock_edge" || it.Entitlement.Permission != "read" || it.Name == "" {
			t.Errorf("item %+v", it)
		}
	}
	// The listed edges behave as their state says.
	if r := e.as("bob").post("/api/v1/requests", requestBody("mock:edge/bob-dev:dev-readers", "")); r.Code != http.StatusAccepted {
		t.Errorf("eligible request = %d %s", r.Code, r.Body)
	}
	if r := e.as("bob").post("/api/v1/requests", requestBody("mock:edge/bob-dev:prod-admins", "")); r.Code != http.StatusForbidden || r.errCode(t) != "PROTECTED_TERRAFORM" {
		t.Errorf("protected request = %d %s", r.Code, r.Body)
	}
	if r := e.as("bob").post("/api/v1/requests", requestBody("mock:edge/bob-dev:unreviewed", "")); r.Code != http.StatusForbidden {
		t.Errorf("unreviewed request = %d %s", r.Code, r.Body)
	}
	// An admin may list a beneficiary's (emergency grants); nobody else may.
	if r := e.as("admin").get("/api/v1/mock/requestables?beneficiary_id=" + ident.ID.String()); r.Code != http.StatusOK || !json.Valid(r.Body) ||
		json.Unmarshal(r.Body, &got) != nil || got.PrincipalKey != "mock:resource/bob-dev" {
		t.Errorf("admin for bob = %d %s", r.Code, r.Body)
	}
	if r := e.as("requester").get("/api/v1/mock/requestables?beneficiary_id=" + ident.ID.String()); r.Code != http.StatusForbidden {
		t.Errorf("requester for bob = %d", r.Code)
	}
	if r := e.as("auditor").get("/api/v1/mock/requestables"); r.Code != http.StatusForbidden {
		t.Errorf("auditor = %d", r.Code)
	}
	// No seeded principal: an empty list, not an error.
	if r := e.as("requester").get("/api/v1/mock/requestables"); r.Code != http.StatusOK || json.Unmarshal(r.Body, &got) != nil || len(got.Items) != 0 {
		t.Errorf("requester = %d %s", r.Code, r.Body)
	}
	// Only with the mock provider.
	off := newEnv(t)
	if r := off.as("requester").get("/api/v1/mock/requestables"); r.Code != http.StatusNotFound {
		t.Errorf("providers none = %d", r.Code)
	}
}
