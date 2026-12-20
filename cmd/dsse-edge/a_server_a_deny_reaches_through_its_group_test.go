package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// Review R1-3 (2026-12-14). A deny naming a group reaches the servers that are its members, and a deleted server is
// no longer one: deleting the only server of a denied group left a deny matching nothing, and deleting one of several
// lifted the deny from that server. A server is not deleted while a deny or sign-in rule reaches it through a group,
// static or dynamic; one only an allow reaches that way is.
func TestAServerADenyReachesThroughItsGroupIsNotDeleted(t *testing.T) {
	const tenant = "tenant_lab_001"
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	assets, rules := assetcatalog.NewStore(), policyrule.NewStore()
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: tenant, AssetStore: assets, RuleStore: rules, AdminAuth: newAdminAuthStore(), Writer: writer})
	for _, body := range []string{
		`{"id":"ep-only","kind":"network","alias":"payroll","address":"payroll.example.invalid"}`,
		`{"id":"ep-a","kind":"network","alias":"build-a","address":"10.20.0.11"}`,
		`{"id":"ep-b","kind":"network","alias":"build-b","address":"10.20.0.12"}`,
		`{"id":"ep-tagged","kind":"network","alias":"hr-share","address":"hr.example.invalid","tags":["hr"]}`,
		`{"id":"ep-open","kind":"network","alias":"wiki","address":"wiki.example.invalid"}`,
	} {
		if rec := doAdmin(t, h, http.MethodPost, "/admin/assets/endpoints", body); rec.Code != 200 {
			t.Fatalf("seed endpoint: %d %s", rec.Code, rec.Body)
		}
	}
	for _, body := range []string{
		`{"id":"grp-payroll","alias":"payroll-servers","static_members":["ep-only"]}`,
		`{"id":"grp-build","alias":"build-servers","static_members":["ep-a","ep-b"]}`,
		`{"id":"grp-hr","alias":"hr-servers","dynamic":{"tag":"hr"}}`,
		`{"id":"grp-open","alias":"open-servers","static_members":["ep-open"]}`,
	} {
		if rec := doAdmin(t, h, http.MethodPost, "/admin/assets/groups", body); rec.Code != 200 {
			t.Fatalf("seed group: %d %s", rec.Code, rec.Body)
		}
	}
	for _, r := range []policyrule.Rule{
		{ID: "r-payroll", TenantID: tenant, Plane: policyrule.PlaneEastWest, Direction: policyrule.DirectionOutbound, Priority: 10, Name: "No payroll", Source: []string{policyrule.SubjectAny}, Destination: []string{"grp-payroll"}, Action: policyrule.Action{Access: policyrule.AccessDeny}, Status: policyrule.StatusActive},
		{ID: "r-build", TenantID: tenant, Plane: policyrule.PlaneEastWest, Direction: policyrule.DirectionOutbound, Priority: 20, Name: "Build servers sign in", Source: []string{policyrule.SubjectAny}, Destination: []string{"grp-build"}, Action: policyrule.Action{Access: policyrule.AccessAuthenticate}, Status: policyrule.StatusActive},
		{ID: "r-hr", TenantID: tenant, Plane: policyrule.PlaneEastWest, Direction: policyrule.DirectionOutbound, Priority: 30, Name: "No HR shares", Source: []string{policyrule.SubjectAny}, Destination: []string{"grp-hr"}, Action: policyrule.Action{Access: policyrule.AccessDeny}, Status: policyrule.StatusActive},
		{ID: "r-open", TenantID: tenant, Plane: policyrule.PlaneEastWest, Direction: policyrule.DirectionOutbound, Priority: 40, Name: "Open servers", Source: []string{policyrule.SubjectAny}, Destination: []string{"grp-open"}, Action: policyrule.Action{Access: policyrule.AccessAllow}, Status: policyrule.StatusActive},
	} {
		if _, err := rules.Upsert(r); err != nil {
			t.Fatal(err)
		}
	}

	for server, rule := range map[string]string{
		"ep-only":   "No payroll",            // the only member of a denied group
		"ep-a":      "Build servers sign in", // one of several members
		"ep-b":      "Build servers sign in",
		"ep-tagged": "No HR shares", // a member by the group's dynamic rule
	} {
		restrictionRefused(t, doAdmin(t, h, http.MethodDelete, "/admin/assets/endpoints/"+server, ""), rule)
		if _, ok := assets.GetEndpoint(tenant, server); !ok {
			t.Fatalf("a refused delete removed %s", server)
		}
	}
	// The deny still reaches the server it was written for.
	if got := assets.ResolveGroupMembers(tenant, "grp-payroll"); !slices.Equal(got, []string{"ep-only"}) {
		t.Fatalf("the denied group's members are now %v", got)
	}
	// A server only an allow reaches through its group is deleted.
	if rec := doAdmin(t, h, http.MethodDelete, "/admin/assets/endpoints/ep-open", ""); rec.Code != 200 {
		t.Fatalf("a server only an allow reaches: %d %s", rec.Code, rec.Body)
	}
	// And once the rule no longer names the group, the server goes.
	if _, err := rules.Delete(tenant, "r-payroll"); err != nil {
		t.Fatal(err)
	}
	rec := doAdmin(t, h, http.MethodDelete, "/admin/assets/endpoints/ep-only", "")
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 200 {
		t.Fatalf("a server no restriction reaches: %d %v", rec.Code, body)
	}
}
