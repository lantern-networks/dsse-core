package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/lantern-networks/dsse-core/vlan"
)

// A network was stored with whatever was typed as its subnets: a value that is not a network range went into the
// firewall export and the sites using the network as it was. The server refuses it with a code the Console can say
// in words, names the value, stores nothing, and does not trim or rewrite a value into a range.
func TestANetworkWhoseSubnetIsNotARangeIsRefusedAndNothingIsStored(t *testing.T) {
	declareOperatorTenantForTest(t, "operator")
	store := vlan.NewStore()
	mux := http.NewServeMux()
	registerVLANRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	customer := adminIdentity{PrincipalID: "admin", TenantID: "acme", Roles: []string{"admin"}, AuthMethod: "admin_session"}

	for _, bad := range []string{"not-a-subnet", "10.20.0.0", "10.0.0.0/33", " 10.30.0.0/16", "10.30.0.0/16 ", "010.0.0.0/8", "fe80::1%eth0/64", ""} {
		body, _ := json.Marshal(map[string]any{"id": "net-tokyo", "name": "Tokyo servers", "class": "server", "cidrs": []string{"10.20.0.0/16", bad}})
		code, result := vlanScopeCall(t, mux, http.MethodPost, "/admin/vlan-objects", string(body), customer)
		var refusal map[string]string
		if code != http.StatusBadRequest || json.Unmarshal([]byte(result), &refusal) != nil {
			t.Fatalf("%q: status %d %s, want 400", bad, code, result)
		}
		if refusal["code"] != "invalid_subnet" || refusal["field"] != "cidrs" || refusal["value"] != bad || refusal["error"] == "" {
			t.Fatalf("%q: refusal = %v", bad, refusal)
		}
		if _, ok := store.GetObject("acme", "net-tokyo"); ok {
			t.Fatalf("%q: a refused network was stored", bad)
		}
	}

	ranges := []string{"10.20.0.0/16", "10.20.1.0/16", "2001:db8::/48", "192.168.1.10/32"}
	body, _ := json.Marshal(map[string]any{"id": "net-tokyo", "name": "Tokyo servers", "class": "server", "cidrs": ranges})
	if code, result := vlanScopeCall(t, mux, http.MethodPost, "/admin/vlan-objects", string(body), customer); code != http.StatusOK {
		t.Fatalf("valid ranges refused: %d %s", code, result)
	}
	saved, ok := store.GetObject("acme", "net-tokyo")
	if !ok || len(saved.CIDRs) != len(ranges) {
		t.Fatalf("saved = %+v", saved)
	}
	for i, r := range ranges {
		if saved.CIDRs[i] != r {
			t.Fatalf("subnet %d stored as %q, want %q as given", i, saved.CIDRs[i], r)
		}
	}
}
