package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// A DLP policy names its Exact-Data-Match datasets as it names its custom identifiers. Deleting a dataset it used
// left the policy with a name nothing detects, silently. The server now refuses that delete and names the policies.
func TestAUsedExactDataMatchDatasetIsNotDeleted(t *testing.T) {
	stores := dlpStoresForTest("in-use-fixture")
	auth := newAdminAuthStore()
	for _, tenant := range []string{"tenant_a", "tenant_b"} {
		auth.UpsertPrincipal(adminPrincipal{ID: tenant, TenantID: tenant, Roles: []string{"admin"}, Status: "active"})
		auth.UpsertAPIToken(adminAPIToken{ID: tenant, TenantID: tenant, TokenHash: adminTokenHash("fixture-" + tenant), Roles: []string{"admin"}, Scopes: []string{"*"}, CreatedByAdminPrincipalID: tenant, Status: "active", ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)})
	}
	for _, tenant := range []string{"tenant_a", "tenant_b"} {
		for name, value := range map[string]string{"customer_record": "CUST-100482", "employee_no": "EMP-556677"} {
			if _, err := stores.fingerprints.SetDatasetDurable(tenant, name, []string{value}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, p := range []model.DLPPolicyObject{
		{ID: "protect", TenantID: "tenant_a", Name: "Protect", Identifiers: []string{"credit_card", "customer_record"}, OnMatch: "block", Status: "active"},
		{ID: "paused", TenantID: "tenant_a", Name: "Paused", Identifiers: []string{"customer_record"}, OnMatch: "observe", Status: "disabled"},
	} {
		if err := stores.policies.Upsert(p); err != nil {
			t.Fatal(err)
		}
	}
	stores.rules.SetRules("tenant_a", []model.DLPRule{{ID: "dlpr_upload", TenantID: "tenant_a", Identifiers: []string{"customer_record"}, OnMatch: "block", Status: "active"}})
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerDLPRoutes(mux, newAdminEndpointMiddleware(testEvaluator(), writer, nil, auth, "", true, nil, nil, nil), testEvaluator(), nil, stores.rules, stores.allowlist, stores.policies, stores.fingerprints, stores.classifiers, newEntitlementStore(map[string]bool{featureDLP: true}), nil, "")
	call := func(method, path, actor string, body any, status int) map[string]any {
		t.Helper()
		var reader *strings.Reader
		if body == nil {
			reader = strings.NewReader("")
		} else {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			reader = strings.NewReader(string(raw))
		}
		req := httptest.NewRequest(method, path, reader)
		req.Header.Set("Authorization", "Bearer fixture-"+actor)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var result map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	strs := func(v any) []string {
		var out []string
		list, _ := v.([]any)
		for _, x := range list {
			out = append(out, x.(string))
		}
		return out
	}
	names := func(tenant string) []string {
		var out []string
		for _, d := range stores.fingerprints.DatasetsForTenant(tenant) {
			out = append(out, d.Name)
		}
		return out
	}

	// A dataset two policies (one of them turned off) and a DLP rule use is not deleted; the refusal names them all.
	got := call("DELETE", "/admin/dlp-fingerprints?name=customer_record", "tenant_a", nil, http.StatusConflict)
	if got["code"] != "identifier_in_use" || !reflect.DeepEqual(strs(got["identifiers"]), []string{"customer_record"}) ||
		!reflect.DeepEqual(strs(got["policies"]), []string{"Paused", "Protect"}) || !reflect.DeepEqual(strs(got["rules"]), []string{"dlpr_upload"}) {
		t.Fatalf("refusal does not name the dataset, the policies and the rule: %v", got)
	}
	if !reflect.DeepEqual(names("tenant_a"), []string{"customer_record", "employee_no"}) {
		t.Fatalf("a refused delete was applied: %v", names("tenant_a"))
	}
	// Replacing its values keeps the name, so every policy keeps detecting it.
	call("POST", "/admin/dlp-fingerprints", "tenant_a", map[string]any{"expected_tenant_id": "tenant_a", "name": "customer_record", "values": []string{"CUST-100915"}}, http.StatusOK)
	// A dataset nothing uses is deleted.
	call("DELETE", "/admin/dlp-fingerprints?name=employee_no", "tenant_a", nil, http.StatusOK)
	// Another tenant's policies do not hold this tenant's datasets.
	call("DELETE", "/admin/dlp-fingerprints?name=customer_record", "tenant_b", nil, http.StatusOK)
	if got := names("tenant_b"); len(got) != 1 || got[0] != "employee_no" {
		t.Fatalf("tenant_b's unused dataset was not deleted: %v", got)
	}

	// Once the policies and the rule stop using it (through their own screens), the delete goes through.
	for _, p := range []map[string]any{
		{"expected_tenant_id": "tenant_a", "id": "protect", "name": "Protect", "identifiers": []string{"credit_card"}, "on_match": "block", "status": "active"},
		{"expected_tenant_id": "tenant_a", "id": "paused", "name": "Paused", "identifiers": []string{"credit_card"}, "on_match": "observe", "status": "disabled"},
	} {
		call("POST", "/admin/dlp-policies", "tenant_a", p, http.StatusOK)
	}
	call("POST", "/admin/dlp-rules", "tenant_a", map[string]any{"expected_tenant_id": "tenant_a", "rules": []model.DLPRule{}}, http.StatusOK)
	call("DELETE", "/admin/dlp-fingerprints?name=customer_record", "tenant_a", nil, http.StatusOK)
	if got := names("tenant_a"); len(got) != 0 {
		t.Fatalf("delete after the policies changed was not applied: %v", got)
	}
}
