package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// Whether the operator may always reach into a tenant is the tenant's consent to give (0.5.2, decision C4). The
// operator chooses it only when creating the tenant; after that only the tenant's own administrators turn it on.
// The operator may still end their own engagement, and the tenant's administrators may turn it on and off.
func TestAnOperatorChoosesWhoRunsATenantOnlyWhenCreatingIt(t *testing.T) {
	declareOperatorTenantForTest(t, "tenant_operator_001")
	store := newOperatorAwareAdminTenantModelStore(model.PolicyBundle{TenantID: "tenant_operator_001"}, time.Now(), filepath.Join(t.TempDir(), "tenants.json"), "tenant_operator_001")
	mux := http.NewServeMux()
	endpoint := func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }
	registerOperatorAccessRoutes(mux, endpoint, store, "", testEvaluator(), nil, nil, "tenant_operator_001", func(id string) string { return id })
	registerTenantAdminRoutes(mux, endpoint, serverConfig{}, testEvaluator(), nil, store, "tenant_operator_001", nil, nil, nil, nil, adminTenantExtraStores{}, "")
	op := adminIdentity{PrincipalID: "adm_operator", TenantID: "tenant_operator_001", Roles: []string{"super_admin"}, AuthMethod: "admin_session"}
	request := func(who adminIdentity, method, url, operate, body string, want int) map[string]any {
		t.Helper()
		r := httptest.NewRequest(method, url, bytes.NewBufferString(body))
		if operate != "" {
			r.Header.Set("X-Operate-Tenant", operate)
		}
		r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{}, who))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s as %s: %d want %d: %s", method, url, who.PrincipalID, w.Code, want, w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	row := func(id string) adminTenantModel {
		t.Helper()
		got, err := store.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// Creating a tenant the operator runs: recorded with who chose it and when, as a later change would be.
	run := request(op, "POST", "/admin/tenants", "", `{"display_name":"Run by us","operator_managed":true}`, 200)
	delegated, _ := run["tenant_id"].(string)
	if run["operator_managed"] != true {
		t.Fatalf("the creation answer does not say the operator runs it: %v", run)
	}
	if got := row(delegated); !got.OperatorManaged || got.OperatorDelegationChangedAt == nil || got.OperatorDelegationChangedBy == nil || *got.OperatorDelegationChangedBy != "adm_operator" {
		t.Fatalf("the delegation chosen at creation is not on the record with who chose it: %+v", got)
	}
	// Creating one that runs itself; the delegation's history and elevations are not the body's to supply.
	self := request(op, "POST", "/admin/tenants", "", `{"display_name":"Runs itself","operator_delegation_withdrawn_by_customer":true,"operator_delegation_changed_by":"someone_else","operator_elevations":[{"id":"e1","granted_by":"x","started_at":"2026-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z"}]}`, 200)
	tenant, _ := self["tenant_id"].(string)
	if got := row(tenant); got.OperatorManaged || got.OperatorDelegationWithdrawnByCustomer || got.OperatorDelegationChangedBy != nil || len(got.OperatorElevations) != 0 {
		t.Fatalf("a created tenant carried delegation state from the request body: %+v", got)
	}

	// After creation the operator cannot turn it on, and is told who can.
	refused := request(op, "PUT", "/admin/operator-delegation", tenant, `{"managed":true}`, http.StatusForbidden)
	if msg, _ := refused["error"].(string); !strings.Contains(msg, "own administrators") {
		t.Fatalf("the refusal does not say who can grant it: %v", refused)
	}
	if row(tenant).OperatorManaged {
		t.Fatal("the operator's refused grant changed the delegation")
	}
	if access := request(op, "GET", "/admin/operator-access", tenant, "", 200); access["operator_may_enable"] != false {
		t.Fatalf("the tenant's screen is told the operator may turn it on: %v", access)
	}

	// The tenant's own administrator turns it on and off, and on again.
	admin := adminIdentity{PrincipalID: "adm_customer", TenantID: tenant, Roles: []string{"admin"}, AuthMethod: "admin_session"}
	request(admin, "PUT", "/admin/operator-delegation", "", `{"managed":true}`, 200)
	if !row(tenant).OperatorManaged {
		t.Fatal("the tenant's administrator could not let the operator run it")
	}
	// The operator ends their own engagement, and cannot take it up again.
	request(op, "PUT", "/admin/operator-delegation", tenant, `{"managed":false}`, 200)
	if row(tenant).OperatorManaged {
		t.Fatal("the operator could not end their own engagement")
	}
	request(op, "PUT", "/admin/operator-delegation", tenant, `{"managed":true}`, http.StatusForbidden)
	request(admin, "PUT", "/admin/operator-delegation", "", `{"managed":true}`, 200)
	request(admin, "PUT", "/admin/operator-delegation", "", `{"managed":false}`, 200)
	if got := row(tenant); got.OperatorManaged || !got.OperatorDelegationWithdrawnByCustomer {
		t.Fatalf("the tenant's withdrawal was not recorded as its own: %+v", got)
	}
	request(op, "PUT", "/admin/operator-delegation", tenant, `{"managed":true}`, http.StatusForbidden)
	request(admin, "PUT", "/admin/operator-delegation", "", `{"managed":true}`, 200)

	// A tenant created as run by the operator stays so when the operator repeats it; nothing changes.
	request(op, "PUT", "/admin/operator-delegation", delegated, `{"managed":true}`, 200)
	if !row(delegated).OperatorManaged {
		t.Fatal("repeating the delegation changed it")
	}
}
