package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/tenantca"
)

// Registering a CA another organization already registered is refused, because every device holding a
// certificate under it would move with it. The refusal named that organization's identifier to whoever asked,
// so a customer administrator could learn which tenant uses a given CA. A caller who is not an operator acting
// across organizations is now told only that it is another organization, with a stable code; the identifier
// stays in the server log and in an operator's answer.
func TestADeviceCAOwnedByAnotherOrganizationIsRefusedWithoutNamingIt(t *testing.T) {
	for _, shape := range []struct {
		name   string
		shared bool
	}{{name: "file", shared: false}, {name: "shared control plane", shared: true}} {
		t.Run(shape.name, func(t *testing.T) {
			handler, _, _, _ := tenantCARoutesForTest(t)
			if shape.shared {
				oldP, oldCP, oldTrust := tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs
				t.Cleanup(func() { tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = oldP, oldCP, oldTrust })
				tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = &transactionalCAFixture{}, true, nil
			}
			_, caPEM := tenantCATestCA(t, "Acme Device CA")
			if res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
				map[string]string{"tenant_id": "tenant_acme", "ca_pem": string(caPEM)}); res.Code != http.StatusCreated {
				t.Fatalf("register for its owner: HTTP %d %s", res.Code, res.Body)
			}

			customer := northwindCARequest(t, handler, http.MethodPost, "/admin/tenant-cas", map[string]string{"ca_pem": string(caPEM)})
			if customer.Code != http.StatusConflict {
				t.Fatalf("a CA of another organization was not refused: HTTP %d %s", customer.Code, customer.Body)
			}
			var answer map[string]any
			if err := json.Unmarshal(customer.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			if answer["code"] != tenantca.CACodeInUseElsewhere {
				t.Fatalf("the refusal carries code %v, want %q: %s", answer["code"], tenantca.CACodeInUseElsewhere, customer.Body)
			}
			if strings.Contains(customer.Body.String(), "tenant_acme") {
				t.Fatalf("a customer administrator was told which organization owns the CA: %s", customer.Body)
			}
			if !strings.Contains(customer.Body.String(), "another organization") {
				t.Fatalf("the refusal does not say the CA belongs to another organization: %s", customer.Body)
			}

			operator := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
				map[string]string{"tenant_id": "tenant_northwind", "ca_pem": string(caPEM)})
			if operator.Code != http.StatusConflict {
				t.Fatalf("operator: HTTP %d %s", operator.Code, operator.Body)
			}
			if !strings.Contains(operator.Body.String(), "tenant_acme") || !strings.Contains(operator.Body.String(), tenantca.CACodeInUseElsewhere) {
				t.Fatalf("an operator acting across organizations was not told the owner: %s", operator.Body)
			}
		})
	}
}
