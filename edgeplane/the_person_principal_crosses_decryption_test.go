package edgeplane

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The decrypt-all handler decides rules naming people by the OS account the steer-mux OPEN cleared for the
// lookup. Decryption is a boundary every per-flow value has to be carried across by hand; one left behind
// turns every decrypted flow's person into "unknown".
func TestThePersonPrincipalCrossesDecryption(t *testing.T) {
	decrypted := httptest.NewRequest(http.MethodGet, "https://files.example/", nil)
	route := NetworkExtensionRuntimeCopyTCPRoute{Host: "files.example", Port: 443, TenantID: "tenant_a", DeviceIdentity: "dev-1",
		AuthOwner: AuthOwner{Principal: "windows:S-1-5-21-1-2-3-1001", Session: "s"}, PersonPrincipal: "windows:S-1-5-21-1-2-3-1001"}
	forward, err := BuildNetworkExtensionLabTLSForwardRequest(decrypted, route)
	if err != nil {
		t.Fatal(err)
	}
	if got := PersonPrincipalFromContext(forward.Context()); got != route.PersonPrincipal {
		t.Fatalf("person principal after decryption = %q, want %q", got, route.PersonPrincipal)
	}
	route.PersonPrincipal = "" // withheld at the OPEN: the flow's organization was not proven
	forward, err = BuildNetworkExtensionLabTLSForwardRequest(decrypted, route)
	if err != nil {
		t.Fatal(err)
	}
	if got := PersonPrincipalFromContext(forward.Context()); got != "" {
		t.Fatalf("a withheld principal reappeared after decryption as %q (the raw owner must not stand in for it)", got)
	}
}
