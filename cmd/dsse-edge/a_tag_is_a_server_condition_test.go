package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/logs"
)

// Tags are given to servers; an enrolled device carries none. A group whose automatic conditions name a tag together
// with steered devices or with an OS includes nothing, and it is refused when it is saved, saying why (0.5.2, review
// R6-5). A tag alone, a tag with "not steered", a tag with an address range, and an OS with "steered" are kept, and a
// group still holds the devices chosen for it beside the servers its tag adds.
func TestATagIsAServerCondition(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	assets := assetcatalog.NewStore()
	devices := assets.SyncEnrolledEndpoints(tenant, []assetcatalog.EnrolledDevice{{Identity: "dev-alice", Name: "alice-mac", Platform: "macos"}}, time.Now())
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, AssetStore: assets})
	do := func(method, path, body string) (int, []byte) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code, rec.Body.Bytes()
	}
	code, raw := do(http.MethodPost, "/admin/assets/endpoints", `{"alias":"prod-db","kind":"network","source":"manual","steered":false,"address":"10.0.0.5","tags":["prod"]}`)
	if code != http.StatusOK {
		t.Fatalf("add server: %d %s", code, raw)
	}
	var server assetcatalog.Endpoint
	if err := json.Unmarshal(raw, &server); err != nil {
		t.Fatal(err)
	}

	for _, body := range []string{
		`{"id":"prod-steered","alias":"Prod steered","dynamic":{"tag":"prod","steered":true}}`,
		`{"id":"prod-macs","alias":"Prod Macs","dynamic":{"tag":" prod ","platform":"macos"}}`,
	} {
		code, raw := do(http.MethodPost, "/admin/assets/groups", body)
		refusal := map[string]string{}
		_ = json.Unmarshal(raw, &refusal)
		if code != http.StatusBadRequest || refusal["code"] != assetcatalog.GroupRuleTagWithDeviceCondition ||
			refusal["field"] != "dynamic.tag" || !strings.HasPrefix(refusal["error"], "tags are a server condition") {
			t.Fatalf("%s: %d %s, want 400 %s", body, code, raw, assetcatalog.GroupRuleTagWithDeviceCondition)
		}
	}
	for _, g := range assets.ListGroups(tenant) {
		if g.ID == "prod-steered" || g.ID == "prod-macs" {
			t.Fatalf("a refused group was stored: %+v", g)
		}
	}

	members := func(id string) []string {
		t.Helper()
		code, raw := do(http.MethodGet, "/admin/assets/groups/"+id+"/members", "")
		if code != http.StatusOK {
			t.Fatalf("members of %s: %d %s", id, code, raw)
		}
		var out []string
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		sort.Strings(out)
		return out
	}
	both := []string{devices[0].ID, server.ID}
	sort.Strings(both)
	for _, c := range []struct {
		id, body string
		want     []string
	}{
		{"prod", `{"id":"prod","alias":"Prod","dynamic":{"tag":"prod"}}`, []string{server.ID}},
		{"prod-servers", `{"id":"prod-servers","alias":"Prod servers","dynamic":{"tag":"prod","steered":false}}`, []string{server.ID}},
		{"prod-range", `{"id":"prod-range","alias":"Prod range","dynamic":{"tag":"prod","subnet":"10.0.0.0/24"}}`, []string{server.ID}},
		{"steered-macs", `{"id":"steered-macs","alias":"Steered Macs","dynamic":{"platform":"macos","steered":true}}`, []string{devices[0].ID}},
		{"alice-and-prod", `{"id":"alice-and-prod","alias":"Alice and prod","static_members":["` + devices[0].ID + `"],"dynamic":{"tag":"prod"}}`, both},
	} {
		if code, raw := do(http.MethodPost, "/admin/assets/groups", c.body); code != http.StatusOK {
			t.Fatalf("%s refused: %d %s", c.id, code, raw)
		}
		if got := members(c.id); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%s members = %v, want %v", c.id, got, c.want)
		}
	}
}
