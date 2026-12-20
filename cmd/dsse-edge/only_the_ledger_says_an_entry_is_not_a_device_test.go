package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/model"
)

// R8-4. A server added by hand cannot be saved as not a device, and one stored so anyway stays in every group of
// servers — all of them, by tag and by address range — and in the deny that names them. An enrolled device changed
// into a service leaves the groups a condition chose, and can still be renamed.
func TestOnlyTheLedgerSaysAnEntryIsNotADevice(t *testing.T) {
	g := newOSGroups(t, nil, "pc-8401", "pc-8402")
	if rec := doAdmin(t, g.handler, "POST", "/admin/assets/endpoints",
		`{"alias":"db-2","kind":"network","source":"manual","steered":false,"address":"10.0.9.8","tags":["db"],"not_a_device":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("a server added by hand as not a device was answered %d %s", rec.Code, rec.Body)
	}

	endpoints, groups, services := g.assets.AuthoredSnapshot()
	endpoints = append(endpoints, assetcatalog.Endpoint{ID: "ep-r84", TenantID: g.tenant, Alias: "db-1", Kind: assetcatalog.KindNetwork,
		Source: assetcatalog.SourceManual, Address: "10.0.9.7", Tags: []string{"db"}, NotADevice: true})
	if _, err := g.assets.ReplaceAuthored(endpoints, groups, services); err != nil {
		t.Fatal(err)
	}
	smb := g.idOf(g.call("POST", "/admin/assets/services", `{"alias":"smb-84","ports":[{"protocol":"tcp","port":445}]}`))
	g.call("POST", "/admin/assets/groups", `{"id":"servers","alias":"Servers","dynamic":{"steered":false}}`)
	g.call("POST", "/admin/assets/groups", `{"id":"databases","alias":"Databases","dynamic":{"tag":"db"}}`)
	g.call("POST", "/admin/assets/groups", `{"id":"range","alias":"Range","dynamic":{"subnet":"10.0.9.0/24"}}`)
	g.call("POST", "/admin/assets/groups", `{"id":"steered","alias":"Steered devices","dynamic":{"steered":true}}`)
	for i, group := range []string{"servers", "databases", "range"} {
		g.call("POST", "/admin/rules", `{"plane":"east_west","direction":"outbound","priority":`+jsonNumber(5+i)+
			`,"source":["*"],"destination":["`+group+`"],"service_id":"`+smb+`","action":{"access":"deny"}}`)
	}
	members := func(group string) []string {
		t.Helper()
		var ids []string
		if err := json.Unmarshal(g.call("GET", "/admin/assets/groups/"+group+"/members", ""), &ids); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	for _, group := range []string{"servers", "databases", "range"} {
		if !slices.Contains(members(group), "ep-r84") {
			t.Fatalf("the server stored as not a device is not in %s: %v", group, members(group))
		}
	}
	r, ok := decision.MatchedEastWestRule(g.policies.EffectiveEastWestRules(g.tenant), model.DecisionRequest{TenantID: g.tenant,
		DeviceID: "pc-8402", TransportDeviceIdentity: "pc-8402", Destination: "10.0.9.7", Protocol: "tcp", DestinationPort: 445})
	if !ok || r.Priority != 5 {
		t.Fatalf("a connection to the server matched %v %d, want the deny of servers at 5", ok, r.Priority)
	}

	g.call("POST", "/admin/enrolled-devices/pc-8401/kind", `{"kind":"service"}`)
	row := g.enrolledRow("pc-8401")
	for _, group := range []string{"servers", "steered"} {
		if slices.Contains(members(group), row.ID) {
			t.Fatalf("the device changed into a service is in %s", group)
		}
	}
	renamed, _ := json.Marshal(func() assetcatalog.Endpoint { r := row; r.Alias = "printer-room"; return r }())
	g.call("POST", "/admin/assets/endpoints", string(renamed))
	if got := g.enrolledRow("pc-8401").Alias; got != "printer-room" {
		t.Fatalf("the service was not renamed: %q", got)
	}
}
