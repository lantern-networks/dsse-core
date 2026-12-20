package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// newOSNode is a control plane with the rules of denyMacsAndWindows in its own organization and in each given, and
// the organizations' CAs the registry holds, if any.
func newOSNode(t *testing.T, registry *tenantca.TenantCARegistry, tenants ...string) *osNode {
	t.Helper()
	isolatedDeviceReports(t)
	g := &osGroups{t: t, tenant: testEvaluator().PolicyBundle.TenantID, ledger: enrolledinventory.NewLedger(),
		assets: assetcatalog.NewStore(), rules: policyrule.NewStore(), policies: policy.NewStore(nil), devices: devicestore.NewStore()}
	g.catalog = newEnrolledCatalog(g.assets, g.ledger)
	w, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	g.handler = newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: g.tenant, Writer: w,
		AdminAuth: newAdminAuthStore(), Registry: connector.NewRegistry(), EnrolledLedger: g.ledger,
		AssetStore: g.assets, RuleStore: g.rules, PolicyStore: g.policies, DeviceStore: g.devices, EnrolledCatalog: g.catalog,
		ObservedExclusions: newObservedExclusionStore(0), AuditIngestReceiverToken: "ship-secret", TenantCARegistry: registry})
	n := &osNode{osGroups: g}
	for _, tenant := range append([]string{g.tenant}, tenants...) {
		n.author(tenant, denyMacsAndWindows)
	}
	return n
}

// R8-5. The OS of a device is taken from an Edge only where the operator named that Edge for the device's
// organization. An Edge named for another organization, and — with no map naming Edges — a certificate an
// organization's CA issued, move neither the device's groups nor the distribution version; the Edge named for it does.
func TestAnOSIsTakenFromAnEdgeOnlyWhereTheOperatorNamedIt(t *testing.T) {
	_, registry, _, _ := tenantCARoutesForTest(t)
	deviceCA, deviceCAPEM := tenantCATestCA(t, "R85 Device CA")
	tenant := testEvaluator().PolicyBundle.TenantID
	if _, err := registry.Register(tenant, deviceCAPEM); err != nil {
		t.Fatal(err)
	}
	n := newOSNode(t, registry)
	n.enrol(tenant, "pc-8501")
	n.enrol(tenant, "pc-8502")
	entry, _ := n.ledger.EntryFor("pc-8501")
	state := deviceState(tenant, "pc-8501", "macOS 26.1", entry.Registration, entry.ReenrolmentNonce, time.Now())
	edge := newOperatorEdge(t, "edge-r85")

	unmoved := func(step string, statuses []int, want int) {
		t.Helper()
		if statuses[0] != want {
			t.Fatalf("%s: answered %d, want %d", step, statuses[0], want)
		}
		n.decides(step, tenant, "pc-8501", 20)
	}
	version := n.assets.DistributionGeneration()
	edge.speaksFor("tenant_other_r85")
	unmoved("an Edge named for another organization", edge.ship(n.handler, state), http.StatusForbidden)
	edge.speaksFor()
	device := leafWithCN(t, "pc-8502")
	unmoved("no map, another device's certificate of the organization", shipAs(t, n.handler, &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{device, deviceCA}, VerifiedChains: [][]*x509.Certificate{{device, deviceCA}}}, state),
		http.StatusAccepted)
	if got := n.assets.DistributionGeneration(); got != version {
		t.Fatalf("a report from who may not say it moved the distribution version from %d to %d", version, got)
	}

	edge.speaksFor(tenant)
	if got := edge.ship(n.handler, state); got[0] != http.StatusAccepted {
		t.Fatalf("the Edge named for the organization was answered %d", got[0])
	}
	n.decides("the Edge named for the organization", tenant, "pc-8501", 10)
}

// R8-5. With no organization's CA registered here, a Windows device's OS is kept, shipped and decided for the
// organization the ledger enrolled it into; a device nobody can place moves no group and no version.
func TestAWindowsOSGoesToTheOrganizationTheLedgerNames(t *testing.T) {
	const customer = "tenant_customer_r85"
	n := newOSNode(t, nil, customer)
	n.enrol(customer, "pc-8511")
	n.enrol("", "pc-8512")
	var shipped []map[string]any
	emit := deviceStateChangeEmit
	deviceStateChangeEmit = func(event map[string]any) { shipped = append(shipped, event) }
	t.Cleanup(func() { deviceStateChangeEmit = emit })

	version := n.assets.DistributionGeneration()
	n.windowsConnect("pc-8512", "Windows 11 24H2")
	if got := n.assets.DistributionGeneration(); got != version {
		t.Fatalf("a device nobody can place moved the distribution version from %d to %d", version, got)
	}
	for _, e := range shipped {
		if e["device_id"] == "pc-8512" && e["os"] != "" {
			t.Fatalf("the OS of a device nobody can place was shipped: %v", e)
		}
	}

	n.windowsConnect("pc-8511", "Windows 11 24H2")
	n.decides("the Windows device connected", customer, "pc-8511", 11)
	deviceRuntime.mu.RLock()
	recorded := deviceRuntime.m["pc-8511"]
	deviceRuntime.mu.RUnlock()
	if recorded == nil || recorded.tenant != customer || recorded.os != "Windows 11 24H2" {
		t.Fatalf("the OS was recorded as %+v, want for %s", recorded, customer)
	}
	entry, _ := n.ledger.EntryFor("pc-8511")
	found := false
	for _, e := range shipped {
		if e["device_id"] == "pc-8511" && e["os"] == "Windows 11 24H2" {
			found = true
			if e["tenant_id"] != customer || e["os_registration"] != entry.Registration || e["os_reenrolment_nonce"] != entry.ReenrolmentNonce {
				t.Fatalf("the OS was shipped as %v, want for %s and its registration", e, customer)
			}
		}
	}
	if !found {
		t.Fatal("the OS was not shipped")
	}
}
