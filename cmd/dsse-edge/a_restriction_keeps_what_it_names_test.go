package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/appcatalog"
	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policyrule"
)

func restrictionRefused(t *testing.T, rec *httptest.ResponseRecorder, rule string) {
	t.Helper()
	var body struct {
		Code  string   `json:"code"`
		Rules []string `json:"rules"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusConflict || body.Code != "restriction_in_use" || len(body.Rules) != 1 || body.Rules[0] != rule {
		t.Fatalf("want 409 restriction_in_use naming %q, got %d %s", rule, rec.Code, rec.Body.String())
	}
}

// A server or group named by a deny or sign-in rule is not deleted from under it.
func TestAServerOrGroupARestrictionNamesIsNotDeleted(t *testing.T) {
	const tenant = "tenant_lab_001"
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	assets, rules := assetcatalog.NewStore(), policyrule.NewStore()
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: tenant, AssetStore: assets, RuleStore: rules, AdminAuth: newAdminAuthStore(), Writer: writer})
	for _, body := range []string{
		`{"id":"ep-db","kind":"network","alias":"database","address":"db.example.invalid"}`,
		`{"id":"ep-wiki","kind":"network","alias":"wiki","address":"wiki.example.invalid"}`,
	} {
		if rec := doAdmin(t, h, http.MethodPost, "/admin/assets/endpoints", body); rec.Code != 200 {
			t.Fatalf("seed endpoint: %d %s", rec.Code, rec.Body)
		}
	}
	if rec := doAdmin(t, h, http.MethodPost, "/admin/assets/groups", `{"id":"grp-contractors","alias":"contractors","static_members":["ep-wiki"]}`); rec.Code != 200 {
		t.Fatalf("seed group: %d %s", rec.Code, rec.Body)
	}
	for _, r := range []policyrule.Rule{
		{ID: "r-deny-db", TenantID: tenant, Plane: policyrule.PlaneEastWest, Direction: policyrule.DirectionOutbound, Priority: 10, Name: "No database from laptops", Source: []string{policyrule.SubjectAny}, Destination: []string{"ep-db"}, Action: policyrule.Action{Access: policyrule.AccessDeny}, Status: policyrule.StatusActive},
		{ID: "r-auth-group", TenantID: tenant, Plane: policyrule.PlaneEgress, Priority: 20, Name: "Contractors sign in", Source: []string{"grp-contractors"}, Destination: []string{policyrule.SubjectAny}, Action: policyrule.Action{Access: policyrule.AccessAuthenticate}, Status: policyrule.StatusActive},
		{ID: "r-allow-wiki", TenantID: tenant, Plane: policyrule.PlaneEastWest, Direction: policyrule.DirectionOutbound, Priority: 30, Name: "Wiki", Source: []string{policyrule.SubjectAny}, Destination: []string{"ep-wiki"}, Action: policyrule.Action{Access: policyrule.AccessAllow}, Status: policyrule.StatusActive},
	} {
		if _, err := rules.Upsert(r); err != nil {
			t.Fatal(err)
		}
	}
	restrictionRefused(t, doAdmin(t, h, http.MethodDelete, "/admin/assets/endpoints/ep-db", ""), "No database from laptops")
	restrictionRefused(t, doAdmin(t, h, http.MethodDelete, "/admin/assets/groups/grp-contractors", ""), "Contractors sign in")
	if _, ok := assets.GetEndpoint(tenant, "ep-db"); !ok {
		t.Fatal("a refused delete removed the server")
	}
	// ep-wiki is named only by an allow, but the sign-in rule reaches it through grp-contractors, and since review R1-3
	// that counts (a_server_a_deny_reaches_through_its_group_test.go has the allow-only case).
	restrictionRefused(t, doAdmin(t, h, http.MethodDelete, "/admin/assets/endpoints/ep-wiki", ""), "Contractors sign in")
}

// A published application a deny or sign-in rule names is neither unpublished nor deleted from under it.
func TestAnApplicationARestrictionNamesStaysPublished(t *testing.T) {
	const tenant = "tenant_lab_001"
	now := time.Now()
	apps, assets, rules := appcatalog.NewStore(), assetcatalog.NewStore(), policyrule.NewStore()
	if _, err := apps.Upsert(context.Background(), appcatalog.Entry{ApplicationID: "hr", Name: "HR", ApplicationType: "private_app"}, tenant, now); err != nil {
		t.Fatal(err)
	}
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "app-admin", TenantID: tenant, Roles: []string{"admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: "app-token", TenantID: tenant, Name: "apps", TokenHash: adminTokenHash("restriction-app-token"), Roles: []string{"admin"}, Scopes: []string{"admin.applications.write"}, CreatedByAdminPrincipalID: "app-admin", CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Status: "active"})
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: auth, AssetStore: assets, ApplicationCatalogStore: apps, RuleStore: rules})
	send := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{"destination":"hr.example.invalid","destination_port":443,"publish_protocol":"web"}`))
		r.Header.Set("Authorization", "Bearer restriction-app-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	if rec := send("POST", "/admin/applications/hr/publish"); rec.Code != 200 {
		t.Fatalf("publish: %d %s", rec.Code, rec.Body)
	}
	if _, err := rules.Upsert(policyrule.Rule{ID: "r-deny-hr", TenantID: tenant, Plane: policyrule.PlaneEastWest, Direction: policyrule.DirectionOutbound, Priority: 10, Name: "No HR for contractors", Source: []string{policyrule.SubjectAny}, Destination: []string{"app-hr"}, Action: policyrule.Action{Access: policyrule.AccessDeny}, Status: policyrule.StatusActive}); err != nil {
		t.Fatal(err)
	}
	restrictionRefused(t, send("POST", "/admin/applications/hr/unpublish"), "No HR for contractors")
	restrictionRefused(t, send("DELETE", "/admin/applications/hr"), "No HR for contractors")
	if _, found := assets.GetEndpoint(tenant, "app-hr"); !found {
		t.Fatal("a refused unpublish removed the rule's destination")
	}
}
