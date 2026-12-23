package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// 0.5.3: inside a tenant that delegated its administration, an operator could write its rules (adminEndpoint
// supplies the permission) while the inspection screen kept "Services you can leave uninspected" greyed out: the
// answer looked at the role alone. A tenant that delegated nothing still gives the operator nothing.
func TestTheInspectionScreenFollowsTheTenantsDelegation(t *testing.T) {
	declareOperatorTenantForTest(t, "operator")
	now := time.Now().UTC()
	store := newAdminTenantModelStore(model.PolicyBundle{TenantID: "operator"}, now)
	for id, delegated := range map[string]bool{"managed": true, "own": false} {
		if _, err := store.Put(context.Background(), adminTenantModel{TenantID: id, DisplayName: id, Status: "active", OperatorManaged: delegated}, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		tenant, method string
		scopes         []string
		want           bool
	}{
		{"managed", "admin_session", nil, true},
		{"own", "admin_session", nil, false},
		{"", "admin_session", nil, false},
		{"managed", "admin_api_token", []string{"admin.policy.read"}, false},
	} {
		identity := adminIdentity{PrincipalID: "op", TenantID: "operator", Roles: []string{"super_admin"}, AuthMethod: c.method, Scopes: c.scopes}
		r := requestWithAdminIdentity(httptest.NewRequest(http.MethodGet, "/admin/inspection-posture", nil), identity)
		if c.tenant != "" {
			r.Header.Set("X-Operate-Tenant", c.tenant)
		}
		got := inspectionPostureForRequest(serverConfig{TenantModelStore: store}, r)
		if got.CanManageRules != c.want || got.Configurable {
			t.Errorf("%+v: can_manage_rules %v, configurable %v", c, got.CanManageRules, got.Configurable)
		}
	}
}

// 0.5.3: the setup list's screen reads soonest_days, and the server sent an English phrase under another name, so
// the days left on a tenant's device authority were never shown.
func TestTheSetupListSendsTheDaysLeftAsANumber(t *testing.T) {
	dir := t.TempDir()
	registry, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{"t": makeTestCA(t, dir, "days-left", 97).pemPath}))
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range organizationSetupReport(organizationSetupSources{Tenant: adminTenantModel{TenantID: "t"}, TenantExists: true,
		Config: serverConfig{TenantCARegistry: registry}, Now: time.Now().Add(-49 * time.Hour)}) {
		if item.Key == "device_identity" {
			if item.Values["count"] != 1 || item.Values["soonest_days"] != 2 {
				t.Fatalf("%+v", item.Values)
			}
			return
		}
	}
	t.Fatal("no device identity item")
}
