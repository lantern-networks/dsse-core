package main

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// compileCounter is the rules in force, counting how often each organization's were compiled.
type compileCounter struct {
	*policy.Store
	mu       sync.Mutex
	compiled map[string]int
}

func (c *compileCounter) SetCompiledEastWestRules(tenant string, rules []decision.EastWestRule) {
	c.mu.Lock()
	c.compiled[tenant]++
	c.mu.Unlock()
	c.Store.SetCompiledEastWestRules(tenant, rules)
}

func (c *compileCounter) take() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.compiled
	c.compiled = map[string]int{}
	return out
}

// R8-6. A device's first report of its OS compiles its own organization's rules, and is in them when the report is
// answered; another organization's rules are not compiled; the same OS said again compiles nothing and moves no
// version. An Edge's shipment of many devices' states compiles each organization once, and every device of it is in
// the rules when the shipment is answered.
func TestAnOSReportCompilesItsOwnOrganizationOnly(t *testing.T) {
	isolatedDeviceReports(t)
	const other = "tenant_other_r86"
	tenant := testEvaluator().PolicyBundle.TenantID
	counter := &compileCounter{Store: policy.NewStore(nil), compiled: map[string]int{}}
	ledger, assets, rules := enrolledinventory.NewLedger(), assetcatalog.NewStore(), policyrule.NewStore()
	now := time.Now().UTC().Format(time.RFC3339)
	devices := []string{"pc-8601"}
	for i := 0; i < 50; i++ {
		devices = append(devices, fmt.Sprintf("pc-87%02d", i))
	}
	for _, id := range devices {
		if _, err := ledger.EnrollGroup(id, tenant, "", "", now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ledger.EnrollGroup("pc-8901", other, "", "", now); err != nil {
		t.Fatal(err)
	}
	w, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	catalog := newEnrolledCatalog(assets, ledger)
	n := &osNode{osGroups: &osGroups{t: t, tenant: tenant, ledger: ledger, assets: assets, rules: rules, policies: counter.Store,
		devices: devicestore.NewStore(), catalog: catalog}}
	n.handler = newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: tenant, Writer: w,
		AdminAuth: newAdminAuthStore(), Registry: connector.NewRegistry(), EnrolledLedger: ledger,
		AssetStore: assets, RuleStore: rules, PolicyStore: counter, DeviceStore: n.devices, EnrolledCatalog: catalog,
		ObservedExclusions: newObservedExclusionStore(0), AuditIngestReceiverToken: "ship-secret"})
	n.author(tenant, denyMacsAndWindows)
	n.author(other, denyMacsAndWindows)
	edge := newOperatorEdge(t, "edge-r86")
	edge.speaksFor(tenant, other)

	counter.take()
	n.macReport("pc-8601", "macOS 26.1")
	n.decides("answered", tenant, "pc-8601", 10)
	if got := counter.take(); got[other] != 0 || got[tenant] == 0 {
		t.Fatalf("a device of %s reported its OS: compiled %v, want %s's rules only", tenant, got, tenant)
	}

	version := assets.DistributionGeneration()
	n.macReport("pc-8601", "macOS 26.1")
	if got := counter.take(); len(got) != 0 {
		t.Fatalf("the same OS said again compiled %v", got)
	}
	if got := assets.DistributionGeneration(); got != version {
		t.Fatalf("the same OS said again moved the distribution version from %d to %d", version, got)
	}

	states := []map[string]any{}
	at := time.Now()
	for _, id := range devices[1:] {
		e, _ := ledger.EntryFor(id)
		states = append(states, deviceState(tenant, id, "Windows 11 24H2", e.Registration, e.ReenrolmentNonce, at))
	}
	for i, status := range edge.ship(n.handler, states...) {
		if status != http.StatusAccepted {
			t.Fatalf("state %d was answered %d", i, status)
		}
	}
	for _, id := range devices[1:] {
		n.decides("the shipment answered", tenant, id, 11)
	}
	if got := counter.take(); got[other] != 0 || got[tenant] != 1 {
		t.Fatalf("50 devices of %s shipped at once: compiled %v, want %s's rules once", tenant, got, tenant)
	}
	n.decides("the other organization", other, "pc-8901", 20)
}
