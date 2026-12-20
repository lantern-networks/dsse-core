package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/logs"
)

// Groups & Services offers automatic membership by steering state and by tag, besides OS and address range (0.5.2).
// The server decides who is in a group, once, for every reader: the members the screen lists are the members the
// rules are compiled with. A steering state that contradicts the other condition includes nothing, and is refused
// like an OS with an address range.
func TestAGroupIncludesBySteeringStateAndTag(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	assets := assetcatalog.NewStore()
	devices := assets.SyncEnrolledEndpoints(tenant, []assetcatalog.EnrolledDevice{{Identity: "dev-alice", Name: "alice-mac", Platform: "macos"}}, time.Now())
	if len(devices) != 1 {
		t.Fatalf("enrolled devices = %v", devices)
	}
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

	// A server carries the tags the server form gives it, and they are kept.
	code, raw := do(http.MethodPost, "/admin/assets/endpoints", `{"alias":"prod-db","kind":"network","source":"manual","steered":false,"address":"10.0.0.5","tags":["prod","db"]}`)
	if code != http.StatusOK {
		t.Fatalf("add server: %d %s", code, raw)
	}
	var server assetcatalog.Endpoint
	if err := json.Unmarshal(raw, &server); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(server.Tags, []string{"prod", "db"}) {
		t.Fatalf("server tags = %v", server.Tags)
	}
	if code, raw := do(http.MethodPost, "/admin/assets/endpoints", `{"alias":"test-db","kind":"network","source":"manual","steered":false,"address":"10.0.0.6","tags":["test"]}`); code != http.StatusOK {
		t.Fatalf("add second server: %d %s", code, raw)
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
		return out
	}
	for _, c := range []struct {
		id, body string
		want     []string
	}{
		{"steered", `{"id":"steered","alias":"Steered","dynamic":{"steered":true}}`, []string{devices[0].ID}},
		{"steered-macs", `{"id":"steered-macs","alias":"Steered Macs","dynamic":{"steered":true,"platform":"macos"}}`, []string{devices[0].ID}},
		{"not-steered", `{"id":"not-steered","alias":"Not steered","dynamic":{"steered":false}}`, nil},
		{"prod", `{"id":"prod","alias":"Production","dynamic":{"tag":"PROD"}}`, []string{server.ID}},
		{"prod-range", `{"id":"prod-range","alias":"Production range","dynamic":{"tag":"prod","subnet":"10.0.0.0/24","steered":false}}`, []string{server.ID}},
	} {
		if code, raw := do(http.MethodPost, "/admin/assets/groups", c.body); code != http.StatusOK {
			t.Fatalf("%s refused: %d %s", c.id, code, raw)
		}
		got := members(c.id)
		if c.want == nil {
			if len(got) != 2 {
				t.Fatalf("%s members = %v, want both servers", c.id, got)
			}
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%s members = %v, want %v", c.id, got, c.want)
		}
		// The rules are compiled from the same membership the screen lists.
		if !reflect.DeepEqual(assets.ResolveGroupMembers(tenant, c.id), got) {
			t.Fatalf("%s: the rules would see %v, the screen lists %v", c.id, assets.ResolveGroupMembers(tenant, c.id), got)
		}
	}
	if got := assets.SourceDeviceTokens(tenant, []string{"steered"}); !reflect.DeepEqual(got, []string{"dev-alice"}) {
		t.Fatalf("a rule from the steered group matches devices %v, want the enrolled device", got)
	}
	if got := assets.DestinationTokens(tenant, []string{"prod"}); !reflect.DeepEqual(got, []string{"10.0.0.5"}) {
		t.Fatalf("a rule to the tagged group reaches %v, want the tagged server", got)
	}

	// A steering state that contradicts the other condition includes nothing, and is refused with its code.
	for _, body := range []string{
		`{"id":"steered-range","alias":"Steered range","dynamic":{"steered":true,"subnet":"10.0.0.0/24"}}`,
		`{"id":"unsteered-macs","alias":"Unsteered Macs","dynamic":{"steered":false,"platform":"macos"}}`,
	} {
		code, raw := do(http.MethodPost, "/admin/assets/groups", body)
		refusal := map[string]string{}
		_ = json.Unmarshal(raw, &refusal)
		if code != http.StatusBadRequest || refusal["code"] != assetcatalog.GroupRuleSteeringStateConflict || refusal["field"] != "dynamic" || refusal["error"] == "" {
			t.Fatalf("%s: %d %s, want 400 %s", body, code, raw, assetcatalog.GroupRuleSteeringStateConflict)
		}
	}
	for _, g := range assets.ListGroups(tenant) {
		if g.ID == "steered-range" || g.ID == "unsteered-macs" {
			t.Fatalf("a refused group was stored: %+v", g)
		}
	}
}
