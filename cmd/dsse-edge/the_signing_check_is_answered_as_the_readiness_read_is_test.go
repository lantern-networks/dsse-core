package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// GET /admin/pki/readiness withholds a finding about another organization's machine. The button beside it, POST
// /admin/pki/readiness/check-signing, returned the same report whole: an administrator of any organization who
// pressed it was named the device whose certificate ends soonest, whoever's it was. And the finding that an
// organization's devices are told the wrong inspection root names organizations and roots in its sentences, which
// the read's rule did not look at. Both routes answer one report, withheld the same way.
func TestTheSigningCheckIsAnsweredAsTheReadinessReadIs(t *testing.T) {
	tenantCARoutesForTest(t) // the harness says which organization is the operator's (tenant_lab_001)
	ledger := enrolledinventory.NewLedger()
	for id, tenant := range map[string]string{"acme-pc-1": "tenant_acme", "northwind-pc-1": "tenant_northwind"} {
		if _, err := ledger.Enroll(id, tenant, "", "2026-12-30T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	report := func() pkiReadinessReport {
		return pkiReadinessReport{Items: []pkiReadinessItem{
			{ID: "device_certificates", Detail: "the certificate held by acme-pc-1 ends soonest", ValueParams: []string{"acme-pc-1"}},
			{ID: "device_certificates_own", Detail: "the certificate held by northwind-pc-1", ValueParams: []string{"northwind-pc-1"}},
			{ID: "interception_announced_root", Detail: "not for tenant_acme (announced aa:bb, signs cc:dd)"},
			{ID: "key_custody", Detail: "the key signs"},
		}}
	}
	for _, c := range []struct {
		name     string
		identity adminIdentity
		whole    bool
	}{
		{"an administrator of one organization", adminIdentity{PrincipalID: "adm_northwind", TenantID: "tenant_northwind", Roles: []string{"admin"}, AuthMethod: "admin_session"}, false},
		{"the operator", adminIdentity{PrincipalID: "adm_operator", TenantID: "tenant_lab_001", Roles: []string{"admin", "super_admin"}, AuthMethod: "admin_session"}, true},
	} {
		mux := http.NewServeMux()
		registerAdminPKIReadinessEndpoint(mux, report, report, ledger, func(_ string, h http.HandlerFunc) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { h(w, requestWithAdminIdentity(r, c.identity)) }
		})
		for _, route := range []struct{ method, path string }{{http.MethodGet, "/admin/pki/readiness"}, {http.MethodPost, "/admin/pki/readiness/check-signing"}} {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(route.method, route.path, nil))
			var got pkiReadinessReport
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
				t.Fatalf("%s, %s %s: HTTP %d %s", c.name, route.method, route.path, rec.Code, rec.Body)
			}
			leaked := strings.Contains(rec.Body.String(), "acme")
			switch {
			case c.whole && (len(got.Items) != 4 || !leaked):
				t.Errorf("%s is not answered the whole report by %s %s: %s", c.name, route.method, route.path, rec.Body)
			case !c.whole && (leaked || len(got.Items) != 2 || got.WithheldOtherOrganizations != 2):
				t.Errorf("%s, %s %s: another organization's findings were answered, or its own withheld: %s", c.name, route.method, route.path, rec.Body)
			}
		}
	}
}
