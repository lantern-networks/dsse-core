package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/logs"
)

// A group's automatic membership was saved as given: an address range that is not one, or an OS together with a
// range, which no endpoint has both of. Either left the group empty with nothing saying why. The server refuses
// them with a code and the field, stores nothing, and still saves a rule that can include something.
func TestAGroupRuleThatCanIncludeNothingIsRefused(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	assets := assetcatalog.NewStore()
	if _, err := assets.UpsertEndpoint(assetcatalog.Endpoint{ID: "db", TenantID: tenant, Alias: "database", Kind: assetcatalog.KindNetwork, Address: "10.0.0.5", Source: assetcatalog.SourceManual}); err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, AssetStore: assets})
	post := func(body string) (int, map[string]string) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/assets/groups", strings.NewReader(body)))
		out := map[string]string{}
		if rec.Code != http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("%s: %d %s", body, rec.Code, rec.Body.String())
			}
		}
		return rec.Code, out
	}
	stored := func(id string) bool {
		for _, g := range assets.ListGroups(tenant) {
			if g.ID == id {
				return true
			}
		}
		return false
	}

	for _, bad := range []string{"not-a-range", "10.0.0.5", "10.0.0.0/33", " 10.0.0.0/24", "10.0.0.0/24 "} {
		body, _ := json.Marshal(map[string]any{"id": "servers", "alias": "Servers", "dynamic": map[string]any{"subnet": bad}})
		code, refusal := post(string(body))
		if code != http.StatusBadRequest || refusal["code"] != "invalid_address_range" || refusal["field"] != "dynamic.subnet" || refusal["value"] != bad || refusal["error"] == "" {
			t.Fatalf("range %q: %d %v, want 400 invalid_address_range", bad, code, refusal)
		}
		if stored("servers") {
			t.Fatalf("range %q: the refused group was stored", bad)
		}
	}
	code, refusal := post(`{"id":"mac-servers","alias":"Mac servers","dynamic":{"platform":"macos","subnet":"10.0.0.0/24"}}`)
	if code != http.StatusBadRequest || refusal["code"] != "platform_with_address_range" || refusal["field"] != "dynamic" || refusal["error"] == "" {
		t.Fatalf("OS and range: %d %v, want 400 platform_with_address_range", code, refusal)
	}
	if stored("mac-servers") {
		t.Fatal("a group with an OS and a range was stored")
	}

	// Either one alone is a rule that can include something, and is saved as given.
	if code, refusal := post(`{"id":"windows","alias":"Windows","dynamic":{"platform":"windows"}}`); code != http.StatusOK {
		t.Fatalf("OS alone refused: %d %v", code, refusal)
	}
	if code, refusal := post(`{"id":"servers","alias":"Servers","dynamic":{"subnet":"10.0.0.0/24"}}`); code != http.StatusOK {
		t.Fatalf("range alone refused: %d %v", code, refusal)
	}
	if members := assets.ResolveGroupMembers(tenant, "servers"); len(members) != 1 || members[0] != "db" {
		t.Fatalf("range group members = %v, want the database", members)
	}
}
