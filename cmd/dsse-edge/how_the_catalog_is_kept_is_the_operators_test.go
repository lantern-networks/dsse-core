package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
)

func serverWithAnOperatorAndACustomer(t *testing.T) (handler http.Handler, operator, customer string) {
	t.Helper()
	withTurns(t, 10*time.Second, 5*time.Second)
	operator, customer = "synthetic-operator-token", "synthetic-customer-token"
	auth := newAdminAuthStore()
	scopes := []string{"admin.state.read", "admin.platform.write", "admin.endpoints.write", "admin.tenant.admin"}
	for _, who := range []struct{ tenant, token, role string }{{"operator", operator, "super_admin"}, {"tenant_customer", customer, "super_admin"}} {
		auth.UpsertPrincipal(adminPrincipal{ID: who.tenant, TenantID: who.tenant, Roles: []string{who.role}, Status: "active"})
		auth.UpsertAPIToken(adminAPIToken{ID: who.tenant, TenantID: who.tenant, TokenHash: adminTokenHash(who.token),
			Roles: []string{who.role}, Scopes: scopes, CreatedByAdminPrincipalID: who.tenant,
			Status: "active", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	}
	handler = newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Registry: connector.NewRegistry(),
		OperatorTenantID: "operator", AdminAuth: auth, SiteStore: newDurableAdminSiteStore(t.TempDir() + "/sites.json"),
		FleetConfigStatus: newFleetConfigStatusStore(time.Second)})
	return handler, operator, customer
}

// How the catalog is kept is the deployment's. An organization's administrator, whatever they hold inside their
// organization, neither reads nor changes it.
func TestHowTheCatalogIsKeptIsNotAnOrganizationsSetting(t *testing.T) {
	handler, _, customer := serverWithAnOperatorAndACustomer(t)
	for _, ask := range []struct{ method, body string }{{http.MethodGet, ""}, {http.MethodPut, `{"keep_as":"rows"}`}, {http.MethodPut, `{"keep_as":"snapshot"}`}} {
		if got := askAdmin(handler, customer, ask.method, "/admin/assets/storage", ask.body); got.Code != http.StatusForbidden {
			t.Fatalf("%s by an organization's administrator answered %d %s, want 403", ask.method, got.Code, got.Body.String())
		}
	}
}

// A deployment whose catalog is a file on one machine has no rows, and says so instead of failing.
func TestACatalogKeptInAFileSaysItHasNoRows(t *testing.T) {
	handler, operator, _ := serverWithAnOperatorAndACustomer(t)
	got := askAdmin(handler, operator, http.MethodGet, "/admin/assets/storage", "")
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"kept_as":""`) {
		t.Fatalf("GET answered %d %s", got.Code, got.Body.String())
	}
	if got := askAdmin(handler, operator, http.MethodPut, "/admin/assets/storage", `{"keep_as":"rows"}`); got.Code != http.StatusConflict {
		t.Fatalf("moving a catalog that has no rows answered %d %s, want 409", got.Code, got.Body.String())
	}
	if got := askAdmin(handler, operator, http.MethodPut, "/admin/assets/storage", `{"keep_as":"somewhere"}`); got.Code != http.StatusBadRequest {
		t.Fatalf("an unknown way of keeping it answered %d, want 400", got.Code)
	}
	if got := askAdmin(handler, operator, http.MethodGet, "/admin/assets/storage", ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"kept_as":""`) {
		t.Fatalf("after the refusals GET answered %d %s", got.Code, got.Body.String())
	}
}
