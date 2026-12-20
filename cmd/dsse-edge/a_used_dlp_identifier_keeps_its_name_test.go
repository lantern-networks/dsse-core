package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/dlp"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// A DLP policy and a DLP rule name their custom identifiers. Renaming or deleting one they use used to leave them
// with a name nothing detects, silently. The server now refuses that change and names the policies and rules.
func TestAUsedDLPIdentifierCannotBeRenamedOrDeleted(t *testing.T) {
	stores := dlpStoresForTest("in-use-fixture")
	auth := newAdminAuthStore()
	for _, tenant := range []string{"tenant_a", "tenant_b"} {
		auth.UpsertPrincipal(adminPrincipal{ID: tenant, TenantID: tenant, Roles: []string{"admin"}, Status: "active"})
		auth.UpsertAPIToken(adminAPIToken{ID: tenant, TenantID: tenant, TokenHash: adminTokenHash("fixture-" + tenant), Roles: []string{"admin"}, Scopes: []string{"*"}, CreatedByAdminPrincipalID: tenant, Status: "active", ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)})
	}
	keyword := func(name, word string) dlp.ClassifierSpec {
		return dlp.ClassifierSpec{Name: name, Kind: dlp.ClassifierKeyword, Keywords: []string{word}}
	}
	library := []dlp.ClassifierSpec{keyword("project_code", "BLUEFIN"), keyword("spare_code", "REDCEDAR"), keyword("free_code", "ORCHID")}
	for _, tenant := range []string{"tenant_a", "tenant_b"} {
		if err := stores.classifiers.SetSpecsDurable(tenant, library); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []model.DLPPolicyObject{
		{ID: "protect", TenantID: "tenant_a", Name: "Protect", Identifiers: []string{"credit_card", "project_code"}, OnMatch: "block", Status: "active"},
		{ID: "paused", TenantID: "tenant_a", Name: "Paused", Identifiers: []string{"project_code"}, OnMatch: "observe", Status: "disabled"},
		{ID: "cards", TenantID: "tenant_a", Name: "Cards", Identifiers: []string{"credit_card"}, OnMatch: "block", Status: "active"},
	} {
		if err := stores.policies.Upsert(p); err != nil {
			t.Fatal(err)
		}
	}
	stores.rules.SetRules("tenant_a", []model.DLPRule{{ID: "dlpr_upload", TenantID: "tenant_a", Identifiers: []string{"spare_code"}, OnMatch: "block", Status: "active"}})
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerDLPRoutes(mux, newAdminEndpointMiddleware(testEvaluator(), writer, nil, auth, "", true, nil, nil, nil), testEvaluator(), nil, stores.rules, stores.allowlist, stores.policies, stores.fingerprints, stores.classifiers, newEntitlementStore(map[string]bool{featureDLP: true}), nil, "")
	call := func(method, path, actor string, body any, status int) map[string]any {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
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
	set := func(specs ...dlp.ClassifierSpec) map[string]any {
		return map[string]any{"expected_tenant_id": "tenant_a", "classifiers": append([]dlp.ClassifierSpec{}, specs...)}
	}
	strs := func(v any) []string {
		var out []string
		for _, x := range v.([]any) {
			out = append(out, x.(string))
		}
		return out
	}
	refused := func(name string, body map[string]any, identifiers, policies, rules []string) {
		t.Helper()
		before := stores.classifiers.SpecsForTenant("tenant_a")
		got := call("POST", "/admin/dlp-classifiers", "tenant_a", body, http.StatusConflict)
		if got["code"] != "identifier_in_use" || !reflect.DeepEqual(strs(got["identifiers"]), identifiers) {
			t.Fatalf("%s: refusal does not name the identifier: %v", name, got)
		}
		if p, _ := got["policies"].([]any); len(p) != len(policies) || (len(policies) > 0 && !reflect.DeepEqual(strs(got["policies"]), policies)) {
			t.Fatalf("%s: refusal does not name the policies %v: %v", name, policies, got)
		}
		if r, _ := got["rules"].([]any); len(r) != len(rules) || (len(rules) > 0 && !reflect.DeepEqual(strs(got["rules"]), rules)) {
			t.Fatalf("%s: refusal does not name the rules %v: %v", name, rules, got)
		}
		if !reflect.DeepEqual(stores.classifiers.SpecsForTenant("tenant_a"), before) {
			t.Fatalf("%s: a refused change was applied", name)
		}
	}

	// A rename of an identifier two policies use (one of them turned off) is refused, naming both policies.
	refused("rename", set(keyword("project_id", "BLUEFIN"), keyword("spare_code", "REDCEDAR"), keyword("free_code", "ORCHID")),
		[]string{"project_code"}, []string{"Paused", "Protect"}, nil)
	// A delete of an identifier a DLP rule uses is refused, naming the rule.
	refused("delete used by a rule", set(keyword("project_code", "BLUEFIN"), keyword("free_code", "ORCHID")),
		[]string{"spare_code"}, nil, []string{"dlpr_upload"})
	// Clearing the whole set is refused for both.
	refused("clear", set(), []string{"project_code", "spare_code"}, []string{"Paused", "Protect"}, []string{"dlpr_upload"})

	// A changed definition under the same name keeps every policy working and is saved.
	call("POST", "/admin/dlp-classifiers", "tenant_a", set(keyword("project_code", "BLUEFIN-2"), keyword("spare_code", "REDCEDAR"), keyword("free_code", "ORCHID")), http.StatusOK)
	// An identifier nothing uses can be renamed and deleted.
	call("POST", "/admin/dlp-classifiers", "tenant_a", set(keyword("project_code", "BLUEFIN-2"), keyword("spare_code", "REDCEDAR"), keyword("unused_code", "ORCHID")), http.StatusOK)
	call("POST", "/admin/dlp-classifiers", "tenant_a", set(keyword("project_code", "BLUEFIN-2"), keyword("spare_code", "REDCEDAR")), http.StatusOK)
	// Another tenant's policies do not hold this tenant's identifiers.
	call("POST", "/admin/dlp-classifiers", "tenant_b", map[string]any{"expected_tenant_id": "tenant_b", "classifiers": []dlp.ClassifierSpec{}}, http.StatusOK)

	// Once the policies and the rule stop using them (through their own screens), the rename and the delete go through.
	for _, p := range []map[string]any{
		{"expected_tenant_id": "tenant_a", "id": "protect", "name": "Protect", "identifiers": []string{"credit_card"}, "on_match": "block", "status": "active"},
		{"expected_tenant_id": "tenant_a", "id": "paused", "name": "Paused", "identifiers": []string{"credit_card"}, "on_match": "observe", "status": "disabled"},
	} {
		call("POST", "/admin/dlp-policies", "tenant_a", p, http.StatusOK)
	}
	call("POST", "/admin/dlp-rules", "tenant_a", map[string]any{"expected_tenant_id": "tenant_a", "rules": []model.DLPRule{}}, http.StatusOK)
	call("POST", "/admin/dlp-classifiers", "tenant_a", set(keyword("project_id", "BLUEFIN-2")), http.StatusOK)
	if got := stores.classifiers.SpecsForTenant("tenant_a"); len(got) != 1 || got[0].Name != "project_id" {
		t.Fatalf("rename after the policies changed was not saved: %v", got)
	}
}
