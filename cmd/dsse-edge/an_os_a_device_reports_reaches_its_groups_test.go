package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// The devices' names say nothing of their OS. A deny for Macs at 10, a deny for Windows devices at 11, and an
// allow for everything else at 20; what is enforced is read from the rules in force, without listing anything.
type osGroups struct {
	t        *testing.T
	tenant   string
	ledger   *enrolledinventory.Ledger
	assets   *assetcatalog.Store
	rules    *policyrule.Store
	policies *policy.Store
	devices  *devicestore.Store
	catalog  *enrolledCatalog
	handler  http.Handler
	server   string // the endpoint the rules name as their destination
}

// isolatedDeviceReports gives a test its own copy of what devices reported, so one test's reports are not read
// by another's.
func isolatedDeviceReports(t *testing.T) {
	t.Helper()
	runtime, fleet := deviceRuntime, fleetDeviceProjectionStore
	deviceRuntime, fleetDeviceProjectionStore = newEndpointRuntimeStore(), newFleetDeviceProjection()
	t.Cleanup(func() { deviceRuntime, fleetDeviceProjectionStore = runtime, fleet })
}

func newOSGroups(t *testing.T, devices *devicestore.Store, enrolled ...string) *osGroups {
	t.Helper()
	isolatedDeviceReports(t)
	g := &osGroups{t: t, tenant: testEvaluator().PolicyBundle.TenantID, ledger: enrolledinventory.NewLedger(),
		assets: assetcatalog.NewStore(), rules: policyrule.NewStore(), policies: policy.NewStore(nil), devices: devices}
	if g.devices == nil {
		g.devices = devicestore.NewStore()
	}
	g.catalog = newEnrolledCatalog(g.assets, g.ledger)
	for _, id := range enrolled {
		if _, err := g.ledger.EnrollGroup(id, g.tenant, "", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	w, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	g.handler = newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: g.tenant, Writer: w,
		AdminAuth: newAdminAuthStore(), Registry: connector.NewRegistry(), EnrolledLedger: g.ledger,
		AssetStore: g.assets, RuleStore: g.rules, PolicyStore: g.policies, DeviceStore: g.devices, EnrolledCatalog: g.catalog,
		ObservedExclusions: newObservedExclusionStore(0), AuditIngestReceiverToken: "ship-secret"})
	g.server = g.idOf(g.call("POST", "/admin/assets/endpoints", `{"alias":"file-server","kind":"network","source":"manual","steered":false,"address":"10.0.0.5"}`))
	smb := g.idOf(g.call("POST", "/admin/assets/services", `{"alias":"smb","ports":[{"protocol":"tcp","port":445}]}`))
	g.call("POST", "/admin/assets/groups", `{"id":"macs","alias":"Macs","dynamic":{"platform":"macos"}}`)
	g.call("POST", "/admin/assets/groups", `{"id":"windows","alias":"Windows devices","dynamic":{"platform":"windows"}}`)
	for _, r := range []struct {
		priority int
		source   string
		access   string
	}{{10, "macs", "deny"}, {11, "windows", "deny"}, {20, "*", "allow"}} {
		g.call("POST", "/admin/rules", `{"plane":"east_west","direction":"outbound","priority":`+jsonNumber(r.priority)+
			`,"source":["`+r.source+`"],"destination":["`+g.server+`"],"service_id":"`+smb+`","action":{"access":"`+r.access+`"}}`)
	}
	return g
}

func (g *osGroups) call(method, path, body string) []byte {
	g.t.Helper()
	rec := doAdmin(g.t, g.handler, method, path, body)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		g.t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
	}
	return rec.Body.Bytes()
}

func (g *osGroups) idOf(raw []byte) string {
	g.t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		g.t.Fatal(err)
	}
	return m["id"].(string)
}

// verified is a request from a device whose certificate proves its identity.
func verified(t *testing.T, r *http.Request, device string) *http.Request {
	t.Helper()
	cert := leafWithCN(t, device)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	return r
}

// macReport is the report a Mac sends every 15 seconds, with the OS it runs.
func (g *osGroups) macReport(device, os string) {
	g.t.Helper()
	body, _ := json.Marshal(map[string]any{"platform": "macos", "effective_app_signing_ids": []string{},
		"posture_source": "macos_collector", "device_os": os})
	rec := httptest.NewRecorder()
	g.handler.ServeHTTP(rec, verified(g.t, httptest.NewRequest(http.MethodPost, "/steer/agent-policy/effective", bytes.NewReader(body)), device))
	if rec.Code != http.StatusNoContent {
		g.t.Fatalf("the Mac's report: %d %s", rec.Code, rec.Body)
	}
}

// windowsRegister is the registration a Windows device sends: it carries no OS.
func (g *osGroups) windowsRegister(device string) {
	g.t.Helper()
	body, _ := json.Marshal(map[string]any{"id": device, "tenant_id": g.tenant, "device_trust_level": "managed",
		"status": "active", "agent_version": "0.5.2"})
	rec := httptest.NewRecorder()
	g.handler.ServeHTTP(rec, verified(g.t, httptest.NewRequest(http.MethodPost, "/devices/register", bytes.NewReader(body)), device))
	if rec.Code != http.StatusCreated {
		g.t.Fatalf("the Windows device's registration: %d %s", rec.Code, rec.Body)
	}
}

// windowsConnect opens the connection a Windows device carries its traffic on, with the OS in its header. The
// test's writer cannot be taken over, so the tunnel itself is not opened; what the header says is read first.
func (g *osGroups) windowsConnect(device, os string) {
	g.t.Helper()
	req := verified(g.t, httptest.NewRequest(http.MethodConnect, "/steer-mux", nil), device)
	req.Header.Set(deviceHeaderOS, os)
	req.Header.Set(postureHeaderEncryption, "on")
	req.Header.Set(postureHeaderFirewall, "on")
	req.Header.Set(postureHeaderSource, "windows_collector")
	g.handler.ServeHTTP(httptest.NewRecorder(), req)
}

// shipped is a device's state as an Edge ships it to its control plane.
func (g *osGroups) shipped(tenant, device, os string) {
	g.t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	body, _ := json.Marshal(map[string]any{"tenant_id": tenant, "device_id": device, "os": os, "timestamp": now,
		"edge": "edge-b", "runtime_observed_at": map[string]string{"os": now}})
	req := httptest.NewRequest(http.MethodPost, "/audit-ingest", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer ship-secret")
	req.Header.Set("x-audit-stream", "device_state.log.jsonl")
	rec := httptest.NewRecorder()
	g.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		g.t.Fatalf("the shipped device state: %d %s", rec.Code, rec.Body)
	}
}

// winner is the priority of the rule in force that decides the device's connection to the server.
func osWinner(t *testing.T, store *policy.Store, tenant, device string) int {
	t.Helper()
	r, ok := decision.MatchedEastWestRule(store.EffectiveEastWestRules(tenant), model.DecisionRequest{TenantID: tenant,
		DeviceID: device, TransportDeviceIdentity: device, Destination: "10.0.0.5", Protocol: "tcp", DestinationPort: 445})
	if !ok {
		t.Fatalf("no rule matched %s", device)
	}
	return r.Priority
}

// osSources is who a compiled rule names, without the placeholder a group with no member compiles to.
func osSources(t *testing.T, store *policy.Store, tenant string, priority int) []string {
	t.Helper()
	for _, r := range store.EffectiveEastWestRules(tenant) {
		if r.Priority == priority {
			out := []string{}
			for _, d := range r.SourceDevices {
				if !strings.Contains(d, "no-such-source-device") {
					out = append(out, d)
				}
			}
			sort.Strings(out)
			return out
		}
	}
	t.Fatalf("no compiled rule at priority %d", priority)
	return nil
}

func (g *osGroups) expect(step string, want map[string]int) {
	g.t.Helper()
	for device, priority := range want {
		if got := osWinner(g.t, g.policies, g.tenant, device); got != priority {
			g.t.Fatalf("%s: %s matched the rule at %d, want %d", step, device, got, priority)
		}
	}
}

// listed checks that the screen lists, for a group, the devices the rule naming it holds.
func (g *osGroups) listed(step, group string, priority int, want []string) {
	g.t.Helper()
	var members []string
	if err := json.Unmarshal(g.call("GET", "/admin/assets/groups/"+group+"/members", ""), &members); err != nil {
		g.t.Fatal(err)
	}
	identities := []string{}
	for _, id := range members {
		if e, ok := g.assets.GetEndpoint(g.tenant, id); ok {
			identities = append(identities, e.Identity)
		}
	}
	sort.Strings(identities)
	if !reflect.DeepEqual(identities, want) {
		g.t.Fatalf("%s: the screen lists %v in %s, want %v", step, identities, group, want)
	}
	if got := osSources(g.t, g.policies, g.tenant, priority); !reflect.DeepEqual(got, want) {
		g.t.Fatalf("%s: the rule naming %s names %v, want %v", step, group, got, want)
	}
}

// R7-1. A Mac's periodic report and a Windows device's connection header put each in the group its OS chooses,
// with nothing listed or saved again; saying the same again moves nothing, and another organization's report
// of the same name changes nothing here.
func TestTheOSADeviceReportsPutsItInTheGroupItsOSChooses(t *testing.T) {
	g := newOSGroups(t, nil, "pc-7001", "pc-7002")
	g.expect("before any report", map[string]int{"pc-7001": 20, "pc-7002": 20})

	before := g.assets.DistributionGeneration()
	g.macReport("pc-7001", "macOS 26.1")
	g.expect("the Mac reported", map[string]int{"pc-7001": 10, "pc-7002": 20})
	moved := g.assets.DistributionGeneration()
	if moved == before {
		t.Fatal("the Mac reported: the catalog's distribution version did not move, so no Edge would take it")
	}
	g.macReport("pc-7001", "macOS 26.1")
	if got := g.assets.DistributionGeneration(); got != moved {
		t.Fatalf("the same OS reported again moved the distribution version from %d to %d", moved, got)
	}

	g.windowsRegister("pc-7002")
	g.expect("the Windows device registered", map[string]int{"pc-7001": 10, "pc-7002": 20})
	g.windowsConnect("pc-7002", "Windows 11 24H2")
	g.expect("the Windows device connected", map[string]int{"pc-7001": 10, "pc-7002": 11})
	moved = g.assets.DistributionGeneration()
	g.windowsConnect("pc-7002", "Windows 11 24H2")
	if got := g.assets.DistributionGeneration(); got != moved {
		t.Fatalf("the same OS in another connection moved the distribution version from %d to %d", moved, got)
	}
	g.listed("reported", "macs", 10, []string{"pc-7001"})
	g.listed("reported", "windows", 11, []string{"pc-7002"})

	// An Edge ships a state of the same name for another organization.
	g.shipped("tenant_somebody_else", "pc-7001", "Windows 11 24H2")
	g.expect("another organization's report", map[string]int{"pc-7001": 10, "pc-7002": 11})
	if got := g.assets.DistributionGeneration(); got != moved {
		t.Fatalf("another organization's report moved the distribution version from %d to %d", moved, got)
	}
	g.listed("another organization's report", "macs", 10, []string{"pc-7001"})
}

// R7-1. A control plane takes the OS an Edge shipped for a device of the organization: an Edge the operator named
// for it, of the registration the device is (review R8-5 and R8-2 of 0.5.2). The shared bearer alone is not one.
func TestAControlPlaneTakesTheOSAnEdgeShipped(t *testing.T) {
	g := newOSGroups(t, nil, "pc-7003")
	g.expect("before", map[string]int{"pc-7003": 20})
	g.shipped(g.tenant, "pc-7003", "macOS 26.1")
	g.expect("the bearer alone shipped the device's report", map[string]int{"pc-7003": 20})
	edge := newOperatorEdge(t, "edge-b")
	edge.speaksFor(g.tenant)
	e, _ := g.ledger.EntryFor("pc-7003")
	edge.ship(g.handler, deviceState(g.tenant, "pc-7003", "macOS 26.1", e.Registration, e.ReenrolmentNonce, time.Now()))
	g.expect("an Edge shipped the device's report", map[string]int{"pc-7003": 10})
	g.listed("shipped", "macs", 10, []string{"pc-7003"})
}

// R7-1. What was reported under a registration that has ended is not the OS of the one that replaced it.
func TestAnOSReportedBeforeARegistrationIsNotItsOS(t *testing.T) {
	g := newOSGroups(t, nil, "pc-7004")
	g.macReport("pc-7004", "macOS 26.1")
	g.expect("the Mac reported", map[string]int{"pc-7004": 10})
	g.call("DELETE", "/admin/enrolled-devices/pc-7004", "")
	g.call("POST", "/admin/enrolled-devices/pc-7004/allow-reenrolment", "")
	g.expect("enrolled again", map[string]int{"pc-7004": 20})
	g.listed("enrolled again", "macs", 10, []string{})
	g.windowsConnect("pc-7004", "Windows 11 24H2")
	g.expect("the new device connected", map[string]int{"pc-7004": 11})
}

// R7-2. The OS a device registers with is found however many devices the organization has, in whatever order: it is
// a report of the registration in force when the device sends it (review R8-2 of 0.5.2), and a control plane
// started afresh has it too.
func TestAnOSIsFoundPastTheFirstThousandDevices(t *testing.T) {
	for _, c := range []struct {
		name   string
		others []string
	}{
		{"the 1,000th", deviceNames("pc-0%03d", 999)},
		{"the 1,001st", deviceNames("pc-0%03d", 1000)},
		{"before the others", deviceNames("pc-9%03d", 1000)},
	} {
		t.Run(c.name, func(t *testing.T) {
			stores := newOSStores(t)
			tenant := testEvaluator().PolicyBundle.TenantID
			now := time.Now()
			for _, id := range c.others {
				if _, err := stores.devices.Register(model.Device{ID: id, TenantID: tenant, OS: "Windows"}, testEvaluator().PolicyBundle, now); err != nil {
					t.Fatal(err)
				}
			}
			first := stores.start(denyMacsAndWindows)
			first.enrol(tenant, "pc-7001")
			first.macRegisters("pc-7001", "macOS")
			first.decides("registered", tenant, "pc-7001", 10)
			first.listed("registered", "macs", 10, []string{"pc-7001"})
			restarted := stores.start(denyMacsAndWindows)
			restarted.decides("at start", tenant, "pc-7001", 10)
			restarted.listed("at start", "macs", 10, []string{"pc-7001"})
		})
	}
}

func deviceNames(format string, n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf(format, i))
	}
	return out
}

// R7-3. The control plane's configuration applied to an Edge that holds nothing of the device, and to one that
// holds an older record of it as a Windows device, gives both the control plane's groups and its deny — also
// after the list is opened there and after a rule is compiled again.
func TestAnEdgeDecidesTheOSTheControlPlaneSent(t *testing.T) {
	g := newOSGroups(t, nil, "pc-7001")
	g.macReport("pc-7001", "macOS 26.1")
	g.expect("on the control plane", map[string]int{"pc-7001": 10})
	bundle := configBundlePayload{
		Enrolled: &enrolledInventoryBundle{Entries: g.ledger.ForTheBundle(), Groups: g.ledger.ListGroups()},
		Rules:    &authoredRuleBundle{Rules: g.rules.Snapshot()},
	}
	bundle.Rules.Endpoints, bundle.Rules.Groups, bundle.Rules.Services = g.assets.AuthoredSnapshot()

	yesterday := time.Now().Add(-24 * time.Hour)
	stale := devicestore.NewStore()
	if _, err := stale.Register(model.Device{ID: "pc-7001", TenantID: g.tenant, Hostname: "pc-7001", OS: "Windows",
		RegisteredAt: yesterday.UTC().Format(time.RFC3339)}, testEvaluator().PolicyBundle, yesterday); err != nil {
		t.Fatal(err)
	}
	for _, edge := range []struct {
		name    string
		devices *devicestore.Store
	}{{"an Edge holding nothing of it", devicestore.NewStore()}, {"an Edge holding yesterday's Windows record", stale}} {
		t.Run(edge.name, func(t *testing.T) {
			ledger, assets, rules, policies := enrolledinventory.NewLedger(), assetcatalog.NewStore(), policyrule.NewStore(), policy.NewStore(nil)
			catalog := newEnrolledCatalog(assets, ledger)
			compile := newAuthoredRuleCompiler(g.tenant, policies, rules, assets, nil, catalog)
			w, err := logs.NewWriter(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { w.Close() })
			handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: g.tenant, Writer: w,
				AdminAuth: newAdminAuthStore(), Registry: connector.NewRegistry(), EnrolledLedger: ledger,
				AssetStore: assets, RuleStore: rules, PolicyStore: policies, DeviceStore: edge.devices,
				EnrolledCatalog: catalog, RecompileAuthoredRules: compile, ConfigSourceURL: "https://control-plane.invalid"})
			if _, err := (configBundleSource{tenantID: g.tenant}).apply(bundle, configApplyTargets{policyStore: policies,
				enrolled: ledger, rules: rules, assets: assets, onRulesApplied: compile}); err != nil {
				t.Fatalf("apply: %v", err)
			}
			same := func(step string) {
				t.Helper()
				if got := osWinner(t, policies, g.tenant, "pc-7001"); got != 10 {
					t.Fatalf("%s: on the Edge the device matched the rule at %d, want the deny at 10", step, got)
				}
				for _, priority := range []int{10, 11} {
					if got, want := osSources(t, policies, g.tenant, priority), osSources(t, g.policies, g.tenant, priority); !reflect.DeepEqual(got, want) {
						t.Fatalf("%s: on the Edge the rule at %d names %v; the control plane's names %v", step, priority, got, want)
					}
				}
			}
			same("applied")
			if rec := doAdmin(t, handler, "GET", "/admin/assets/endpoints", ""); rec.Code != http.StatusOK {
				t.Fatalf("the list: %d %s", rec.Code, rec.Body)
			}
			same("the list opened")
			compile()
			same("compiled again")
		})
	}
}
