package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/vlan"
)

// A network's ranges are changed in place (0.5.2): the same id and organization, so a site that names it keeps it
// and reaches the new ranges. Deleting and adding it again gave it a new id and the site lost it.
func TestANetworkIsChangedInPlace(t *testing.T) {
	declareOperatorTenantForTest(t, "tenant_operator_001")
	store := vlan.NewStore()
	for _, o := range []model.VLANObject{
		{ID: "office", TenantID: "tenant_one", Name: "Office", Class: "management", CIDRs: []string{"10.1.0.0/24"}, Metadata: map[string]any{"vlan": "10"}},
		{ID: "office", TenantID: "tenant_two", Name: "Office", Class: "server", CIDRs: []string{"10.2.0.0/24"}},
		{ID: "shared", Name: "Shared", Class: "server", CIDRs: []string{"10.9.0.0/24"}},
	} {
		if _, err := store.UpsertObject(o); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerVLANRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	one := adminIdentity{PrincipalID: "adm_one", TenantID: "tenant_one", Roles: []string{"admin"}, AuthMethod: "admin_session"}
	operator := adminIdentity{PrincipalID: "adm_op", TenantID: "tenant_operator_001", Roles: []string{"owner"}, AuthMethod: "admin_session"}

	// The organization changes its own: the name and ranges change; the id, organization, class and metadata stay.
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office",
		`{"name":"Head office","cidrs":["10.1.0.0/23","fd00::/64"]}`, one); code != http.StatusOK {
		t.Fatalf("an organization changes its own network: %d %s", code, body)
	}
	got, ok := store.GetObject("tenant_one", "office")
	if !ok || got.TenantID != "tenant_one" || got.Name != "Head office" || got.Class != "management" ||
		strings.Join(got.CIDRs, ",") != "10.1.0.0/23,fd00::/64" || got.Metadata["vlan"] != "10" {
		t.Fatalf("the changed network: %+v", got)
	}
	if other, _ := store.GetObject("tenant_two", "office"); other.CIDRs[0] != "10.2.0.0/24" {
		t.Fatalf("changing one organization's network changed another's: %+v", other)
	}
	// A binding to the id resolves the new ranges.
	if _, cidrs := namedNetworkOfABinding(store, "tenant_one", "office"); strings.Join(cidrs, ",") != "10.1.0.0/23,fd00::/64" {
		t.Fatalf("a site's binding to the changed network resolves %v", cidrs)
	}

	// Validated as a new network is; a refusal changes nothing.
	for _, bad := range []string{`{"name":"x","cidrs":["10.1.0.0"]}`, `{"name":"x","cidrs":[]}`, `{"name":"x","class":"router","cidrs":["10.1.0.0/24"]}`} {
		if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office", bad, one); code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", bad, code, body)
		}
	}
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office", `{"name":"x","cidrs":["10.1.0.0"]}`, one); !strings.Contains(body, `"code":"invalid_subnet"`) {
		t.Fatalf("a subnet that is not a range is not named as one: %d %s", code, body)
	}
	// The id and the organization are not changed by the body.
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office", `{"id":"other","cidrs":["10.1.0.0/24"]}`, one); code != http.StatusBadRequest {
		t.Fatalf("a body naming another id: %d %s", code, body)
	}
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office", `{"tenant_id":"tenant_two","cidrs":["10.1.0.0/24"]}`, one); code == http.StatusOK {
		t.Fatalf("a body naming another organization: %d %s", code, body)
	}
	if got, _ := store.GetObject("tenant_one", "office"); got.Name != "Head office" || strings.Join(got.CIDRs, ",") != "10.1.0.0/23,fd00::/64" {
		t.Fatalf("a refused change changed the network: %+v", got)
	}
	if other, _ := store.GetObject("tenant_two", "office"); other.CIDRs[0] != "10.2.0.0/24" {
		t.Fatalf("a refused change changed another organization's network: %+v", other)
	}

	// A network that is not there is answered 404 and not created.
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/absent", `{"name":"x","cidrs":["10.5.0.0/24"]}`, one); code != http.StatusNotFound {
		t.Fatalf("a change to an absent network: %d %s", code, body)
	}
	if _, ok := store.GetObject("tenant_one", "absent"); ok {
		t.Fatal("a change to an absent network created it")
	}

	// A customer does not change the deployment's own network, nor another organization's by naming it.
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/shared", `{"name":"x","cidrs":["10.5.0.0/24"]}`, one); code != http.StatusForbidden {
		t.Fatalf("a customer changed the deployment's own network: %d %s", code, body)
	}
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office?tenant_id=tenant_two", `{"name":"x","cidrs":["10.5.0.0/24"]}`, one); code != http.StatusForbidden {
		t.Fatalf("a customer named another organization's network: %d %s", code, body)
	}

	// The operator, for the whole deployment: changes the deployment's own when it names it, and stays on that row.
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/shared?tenant_id=", `{"name":"Shared","cidrs":["10.8.0.0/24"]}`, operator); code != http.StatusOK {
		t.Fatalf("the operator changes the deployment's own network: %d %s", code, body)
	}
	if shared, _ := store.GetObject("", "shared"); shared.TenantID != "" || shared.CIDRs[0] != "10.8.0.0/24" {
		t.Fatalf("the deployment's own network: %+v", shared)
	}
	if owners := store.OwnersOfObject("shared"); len(owners) != 1 || owners[0] != "" {
		t.Fatalf("changing the deployment's own network filed a copy under an organization: %v", owners)
	}
	// Two organizations have "office": the operator is asked to name whose; a customer's named from the whole
	// deployment is refused (its delegation is asked with it selected), and is changed with it selected.
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office", `{"name":"x","cidrs":["10.5.0.0/24"]}`, operator); code != http.StatusConflict {
		t.Fatalf("the operator's change to an id two organizations have: %d %s", code, body)
	}
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office?tenant_id=tenant_two", `{"name":"x","cidrs":["10.5.0.0/24"]}`, operator); code != http.StatusForbidden {
		t.Fatalf("the operator changed a customer's network without selecting the customer: %d %s", code, body)
	}
	r := httptest.NewRequest(http.MethodPut, "/admin/vlan-objects/office", strings.NewReader(`{"name":"Office","cidrs":["10.2.0.0/23"]}`))
	r.Header.Set("X-Operate-Tenant", "tenant_two")
	r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{}, operator))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("the operator's change in the selected owning organization: %d %s", rec.Code, rec.Body.String())
	}
	if other, _ := store.GetObject("tenant_two", "office"); other.TenantID != "tenant_two" || other.CIDRs[0] != "10.2.0.0/23" {
		t.Fatalf("the customer's network after the operator's change: %+v", other)
	}
}

// A deployment whose configuration comes from the control plane does not take the change on an Edge.
func TestANetworkChangeIsRefusedWhereTheConfigurationIsSourced(t *testing.T) {
	store := vlan.NewStore()
	if _, err := store.UpsertObject(model.VLANObject{ID: "office", TenantID: "tenant_one", Class: "server", CIDRs: []string{"10.1.0.0/24"}}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerVLANRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "https://cp.example.test")
	one := adminIdentity{PrincipalID: "adm_one", TenantID: "tenant_one", Roles: []string{"admin"}, AuthMethod: "admin_session"}
	if code, body := vlanScopeCall(t, mux, http.MethodPut, "/admin/vlan-objects/office", `{"cidrs":["10.5.0.0/24"]}`, one); code == http.StatusOK {
		t.Fatalf("a sourced Edge took the change: %d %s", code, body)
	}
	if got, _ := store.GetObject("tenant_one", "office"); got.CIDRs[0] != "10.1.0.0/24" {
		t.Fatalf("a refused change changed the network: %+v", got)
	}
}
