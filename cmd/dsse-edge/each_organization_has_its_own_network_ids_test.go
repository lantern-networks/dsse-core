package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/vlan"
)

// 0.4.3 acceptance (2026-11-15): each organization has its own network ids. Two organizations write the same id
// and each has its own; an organization deletes its own; the deployment's operator, answering for the whole
// deployment, deletes the one definition of an id and is asked to name the organization where two have it.
func TestEachOrganizationHasItsOwnNetworkIDs(t *testing.T) {
	declareOperatorTenantForTest(t, "tenant_operator_001")
	store := vlan.NewStore()
	mux := http.NewServeMux()
	registerVLANRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	one := adminIdentity{PrincipalID: "adm_one", TenantID: "tenant_one", Roles: []string{"admin"}, AuthMethod: "admin_session"}
	two := adminIdentity{PrincipalID: "adm_two", TenantID: "tenant_two", Roles: []string{"admin"}, AuthMethod: "admin_session"}
	operator := adminIdentity{PrincipalID: "adm_op", TenantID: "tenant_operator_001", Roles: []string{"owner"}, AuthMethod: "admin_session"}
	for _, who := range []adminIdentity{one, two} {
		if code, body := vlanScopeCall(t, mux, http.MethodPost, "/admin/vlan-objects",
			`{"id":"office","class":"server","cidrs":["10.`+map[string]string{"tenant_one": "1", "tenant_two": "2"}[who.TenantID]+`.0.0/24"]}`, who); code != http.StatusOK {
			t.Fatalf("%s writes the id: %d %s", who.TenantID, code, body)
		}
	}
	for tenant, want := range map[string]string{"tenant_one": "10.1.0.0/24", "tenant_two": "10.2.0.0/24"} {
		if o, ok := store.GetObject(tenant, "office"); !ok || o.CIDRs[0] != want {
			t.Fatalf("%s's definition: %+v", tenant, o)
		}
	}
	// The operator, for the whole deployment: two organizations have the id.
	if code, body := vlanScopeCall(t, mux, http.MethodDelete, "/admin/vlan-objects/office", "", operator); code != http.StatusConflict {
		t.Fatalf("an operator's deletion of an id two organizations have: %d %s", code, body)
	}
	// An organization deletes its own; the other's stays.
	if code, body := vlanScopeCall(t, mux, http.MethodDelete, "/admin/vlan-objects/office", "", one); code != http.StatusOK {
		t.Fatalf("an organization deletes its own: %d %s", code, body)
	}
	if _, ok := store.GetObject("tenant_one", "office"); ok {
		t.Fatal("the organization's own definition was not deleted")
	}
	if _, ok := store.GetObject("tenant_two", "office"); !ok {
		t.Fatal("deleting one organization's definition deleted another's")
	}
	// One organization has it: the operator does not delete it without selecting that organization (0.5.0 candidate
	// review — that skipped the organization's delegation), and does once it is selected.
	if code, body := vlanScopeCall(t, mux, http.MethodDelete, "/admin/vlan-objects/office", "", operator); code != http.StatusForbidden {
		t.Fatalf("an operator deleted a customer's definition without selecting the customer: %d %s", code, body)
	}
	if _, ok := store.GetObject("tenant_two", "office"); !ok {
		t.Fatal("the refused deletion deleted the definition")
	}
	r := httptest.NewRequest(http.MethodDelete, "/admin/vlan-objects/office", nil)
	r.Header.Set("X-Operate-Tenant", "tenant_two")
	r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{}, operator))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("an operator's deletion in the selected owning organization: %d %s", rec.Code, rec.Body.String())
	}
	if len(store.ListObjects()) != 0 {
		t.Fatalf("left: %+v", store.ListObjects())
	}
}

// A connector binding resolves the network of its own organization's id, or the deployment's own, never another
// organization's (each organization has its own ids, 0.4.3 acceptance).
func TestABindingResolvesItsOrganizationsNetwork(t *testing.T) {
	store := vlan.NewStore()
	for _, o := range []model.VLANObject{
		{ID: "office", TenantID: "tenant_one", Name: "One", Class: "server", CIDRs: []string{"10.1.0.0/24"}},
		{ID: "office", TenantID: "tenant_two", Name: "Two", Class: "server", CIDRs: []string{"10.2.0.0/24"}},
		{ID: "shared", Name: "Shared", Class: "server", CIDRs: []string{"10.9.0.0/24"}},
	} {
		if _, err := store.UpsertObject(o); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ tenant, id, name string }{
		{"tenant_one", "office", "One"}, {"tenant_two", "office", "Two"}, {"tenant_one", "shared", "Shared"}, {"tenant_three", "office", ""},
	} {
		if name, _ := namedNetworkOfABinding(store, c.tenant, c.id); name != c.name {
			t.Fatalf("%s's binding to %q resolved %q, not %q", c.tenant, c.id, name, c.name)
		}
	}
}

// 0.5.0 candidate re-review, P2: from the whole deployment, the deletion names whose definition it is (tenant_id; empty
// for the deployment's own) and removes that one, whatever other organization has the same id; a customer's named
// from the whole deployment is refused (its delegation is asked with that customer entered); another caller may name
// only its own organization.
func TestADeletionNamesWhoseNetworkItIs(t *testing.T) {
	declareOperatorTenantForTest(t, "tenant_operator_001")
	store := vlan.NewStore()
	for _, o := range []model.VLANObject{
		{ID: "office", Class: "server", CIDRs: []string{"10.9.0.0/24"}},
		{ID: "office", TenantID: "tenant_operator_001", Class: "server", CIDRs: []string{"10.8.0.0/24"}},
		{ID: "office", TenantID: "tenant_two", Class: "server", CIDRs: []string{"10.2.0.0/24"}},
	} {
		if _, err := store.UpsertObject(o); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerVLANRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	operator := adminIdentity{PrincipalID: "adm_op", TenantID: "tenant_operator_001", Roles: []string{"owner"}, AuthMethod: "admin_session"}
	two := adminIdentity{PrincipalID: "adm_two", TenantID: "tenant_two", Roles: []string{"admin"}, AuthMethod: "admin_session"}
	has := func(tenant string) bool {
		for _, o := range store.ListObjects() {
			if o.ID == "office" && o.TenantID == tenant {
				return true
			}
		}
		return false
	}
	if code, body := vlanScopeCall(t, mux, http.MethodDelete, "/admin/vlan-objects/office?tenant_id=tenant_two", "", operator); code != http.StatusForbidden {
		t.Fatalf("a customer's definition named from the whole deployment: %d %s", code, body)
	}
	if code, body := vlanScopeCall(t, mux, http.MethodDelete, "/admin/vlan-objects/office?tenant_id=", "", operator); code != http.StatusOK {
		t.Fatalf("the deployment's own definition named: %d %s", code, body)
	}
	if has("") || !has("tenant_operator_001") || !has("tenant_two") {
		t.Fatalf("naming the deployment's own removed another: %+v", store.ListObjects())
	}
	// With no definition of the deployment's own in the way, a customer naming another organization is refused, and
	// its own is not deleted in its place.
	if code, body := vlanScopeCall(t, mux, http.MethodDelete, "/admin/vlan-objects/office?tenant_id=tenant_operator_001", "", two); code != http.StatusForbidden {
		t.Fatalf("a customer named another organization's definition: %d %s", code, body)
	}
	if !has("tenant_two") || !has("tenant_operator_001") {
		t.Fatalf("a refused deletion deleted: %+v", store.ListObjects())
	}
	if code, body := vlanScopeCall(t, mux, http.MethodDelete, "/admin/vlan-objects/office?tenant_id=tenant_operator_001", "", operator); code != http.StatusOK {
		t.Fatalf("the operator's own organization's definition named: %d %s", code, body)
	}
	if has("tenant_operator_001") || !has("tenant_two") {
		t.Fatalf("naming the operator's own removed another: %+v", store.ListObjects())
	}
}
