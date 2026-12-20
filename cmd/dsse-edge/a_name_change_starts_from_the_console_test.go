package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// The Console starts a change of the name a tenant's devices dial (0.5.2, B6) without a name anybody types: the
// read offers the name made from the tenant's id, and a rename that names none moves to it.
func TestARenameWithNoNameMovesToTheNameMadeFromTheID(t *testing.T) {
	const tenant, bearer = "tenant_operator_001", "raw-operator-rename"
	declareOperatorTenantForTest(t, tenant)
	before, _ := deploymentNameSuffixValue.Load().(string)
	t.Cleanup(func() { deploymentNameSuffixValue.Store(before) })
	now := time.Now().UTC()
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "adm_rename", TenantID: tenant, Subject: "sub_rename",
		Email: "operator@example.invalid", Roles: []string{"admin", "super_admin"}, IDPID: "keycloak_lab",
		Status: "active", CreatedAt: now.Add(-time.Hour).Format(time.RFC3339)})
	auth.UpsertAPIToken(adminAPIToken{ID: "tok_rename", TenantID: tenant, Name: "operator",
		TokenHash: adminTokenHash(bearer), Roles: []string{"admin", "super_admin"}, Scopes: []string{"*"},
		CreatedByAdminPrincipalID: "adm_rename", CreatedAt: now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Status: "active"})
	tenants := newOperatorAwareAdminTenantModelStore(model.PolicyBundle{}, now, "", tenant)
	if _, err := tenants.Put(context.Background(), adminTenantModel{TenantID: tenant, DisplayName: "Operator", Status: "active"}, now); err != nil {
		t.Fatal(err)
	}
	authority := newTenantTransportAuthority(nil, func([]byte) error { return nil }, time.Now)
	if _, err := authority.EnsureCA(tenant, "operator-company.dsse.invalid"); err != nil {
		t.Fatal(err)
	}
	server := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: auth, TenantModelStore: tenants,
		OperatorTenantID: tenant, TenantTransportAuthority: authority})
	call := func(method, path string, body any) (int, map[string]any) {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("authorization", "Bearer "+bearer)
		req.Header.Set("x-operate-tenant", tenant)
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// Without a suffix no name can be made: none is offered, and a rename that names none is refused.
	deploymentNameSuffixValue.Store("")
	if code, state := call(http.MethodGet, "/admin/tenant-transport-authority", nil); code != http.StatusOK || state["derived_server_name"] != nil {
		t.Fatalf("read without a suffix: %d %v", code, state)
	}
	if code, body := call(http.MethodPost, "/admin/tenant-transport-authority/rename", map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("rename with no name and no suffix: %d %v", code, body)
	}

	declareDeploymentNameSuffix("dsse.invalid", "")
	derived := organizationTransportServerName(tenant, "dsse.invalid")
	if derived == "" || derived == "operator-company.dsse.invalid" {
		t.Fatalf("derived name %q", derived)
	}
	code, state := call(http.MethodGet, "/admin/tenant-transport-authority", nil)
	if code != http.StatusOK || state["derived_server_name"] != derived || state["server_name"] != "operator-company.dsse.invalid" {
		t.Fatalf("read: %d %v", code, state)
	}
	code, moved := call(http.MethodPost, "/admin/tenant-transport-authority/rename", map[string]any{})
	if code != http.StatusOK || moved["server_name"] != derived || moved["previous_server_name"] != "operator-company.dsse.invalid" {
		t.Fatalf("rename with no name: %d %v", code, moved)
	}
	if _, state := call(http.MethodGet, "/admin/tenant-transport-authority", nil); state["renaming"] != true || state["server_name"] != derived {
		t.Fatalf("after the rename: %v", state)
	}
}
