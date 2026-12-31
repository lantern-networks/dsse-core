package main

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// GET /admin/recovery-readiness names, device by device, who has no way back if its certificate breaks. The
// measurement covers every organization on the node, and the route answered it whole to any caller who may read
// logs: an auditor of one customer read the device and Connector names of every other, and the recovery names they
// were told. A caller is answered for its own organization; the deployment's answer is for a caller who is answered
// for the whole deployment (the installer asks with the operator's credential).
func TestRecoveryReadinessIsAnsweredForTheCallersOrganization(t *testing.T) {
	handler, _, _, _ := tenantCARoutesForTest(t)
	var asked []string
	snapshot := func(only string) any {
		asked = append(asked, "organization="+only)
		return recoveryNameReadiness{Name: "recovery.example.test"}
	}
	previous := recoveryReadinessSnapshot.Load()
	recoveryReadinessSnapshot.Store(&snapshot)
	t.Cleanup(func() { recoveryReadinessSnapshot.Store(previous) })

	if res := northwindCARequest(t, handler, http.MethodGet, "/admin/recovery-readiness", nil); res.Code != http.StatusOK {
		t.Fatalf("a customer's administrator: HTTP %d %s", res.Code, res.Body)
	}
	if res := doTenantCARequest(t, handler, http.MethodGet, "/admin/recovery-readiness", nil); res.Code != http.StatusOK {
		t.Fatalf("the operator: HTTP %d %s", res.Code, res.Body)
	}
	if got := strings.Join(asked, " "); got != "organization=tenant_northwind organization=" {
		t.Fatalf("the measurement was asked for %q; a customer is answered for its own organization and the operator for the deployment", got)
	}

	// What an answer about one organization is measured over.
	ledger := enrolledinventory.NewLedger()
	for id, tenant := range map[string]string{"acme-pc": "tenant_acme", "northwind-pc": "tenant_northwind", "northwind-conn": "tenant_northwind", "old-pc": ""} {
		if _, err := ledger.Enroll(id, tenant, "", "2026-12-30T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	for only, want := range map[string]string{
		"":                 "acme-pc northwind-conn northwind-pc old-pc",
		"tenant_northwind": "northwind-conn northwind-pc",
		"tenant_acme":      "acme-pc",
		"tenant_lab_001":   "old-pc", // an identity with no organization is the node's own
		"tenant_nobody":    "",
	} {
		if got := strings.Join(recoveryIdentitiesOf(ledger, "tenant_lab_001", only), " "); got != want {
			t.Errorf("identities measured for %q: %q, want %q", only, got, want)
		}
	}
	if got := strings.Join(recoveryOrganizationsOf(ledger, "tenant_lab_001", "tenant_northwind"), " "); got != "tenant_northwind" {
		t.Errorf("organizations measured for one organization: %q", got)
	}
	if got := strings.Join(recoveryOrganizationsOf(ledger, "tenant_lab_001", ""), " "); got != "tenant_acme tenant_lab_001 tenant_northwind" {
		t.Errorf("organizations measured for the deployment: %q", got)
	}
	// And the measurement is made over them.
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range []string{"recoveryIdentitiesOf(enrolledLedger, tenant, only)", "recoveryOrganizationsOf(enrolledLedger, tenant, only)"} {
		if !strings.Contains(string(src), call) {
			t.Errorf("the measurement does not call %s", call)
		}
	}
}
