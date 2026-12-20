package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/connector"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// osRule is a rule of the tests below: from a group (or everybody) to the file server's SMB.
type osRule struct {
	priority int
	source   string
	access   string
}

// The rules newOSGroups writes: Macs denied at 10, Windows devices at 11, everything else allowed at 20.
var denyMacsAndWindows = []osRule{{10, "macs", "deny"}, {11, "windows", "deny"}, {20, "*", "allow"}}

// sharedLedgerStore is a ledger store two control planes read and write under its lock, as the shared database is.
type sharedLedgerStore struct {
	mu   sync.Mutex
	data []byte
}

func (s *sharedLedgerStore) Load() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.data), nil
}

func (s *sharedLedgerStore) Save(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data = bytes.Clone(b)
	return nil
}

func (s *sharedLedgerStore) UpdateContext(_ context.Context, edit func([]byte) ([]byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := edit(bytes.Clone(s.data))
	if err != nil {
		return err
	}
	s.data = raw
	return nil
}

// osStores is what a control plane keeps across a restart and shares with its standby: the ledger, the catalog and
// the rules, and the devices' registrations.
type osStores struct {
	t        *testing.T
	dir      string
	ledger   *sharedLedgerStore
	devices  *devicestore.Store
	authored bool
}

func newOSStores(t *testing.T) *osStores {
	return &osStores{t: t, dir: t.TempDir(), ledger: &sharedLedgerStore{}, devices: devicestore.NewStore()}
}

// osNode is one control-plane process over the stores, with what devices reported to it and nothing else: what
// another process heard is not in it.
type osNode struct {
	*osGroups
	runtime *endpointRuntimeStore
	fleet   *fleetDeviceProjection
	compile func()
}

// start starts a control plane over the stores. The first one writes the rules, for each organization given.
func (s *osStores) start(rules []osRule, tenants ...string) *osNode {
	t := s.t
	t.Helper()
	n := &osNode{runtime: newEndpointRuntimeStore(), fleet: newFleetDeviceProjection()}
	g := &osGroups{t: t, tenant: testEvaluator().PolicyBundle.TenantID, ledger: enrolledinventory.NewLedger(),
		assets: assetcatalog.NewStore(), rules: policyrule.NewStore(), policies: policy.NewStore(nil), devices: s.devices}
	if err := g.ledger.SetPersisterChecked(s.ledger); err != nil {
		t.Fatal(err)
	}
	if err := g.assets.SetPersister(blobstore.FilePersister{Path: filepath.Join(s.dir, "catalog.json")}); err != nil {
		t.Fatal(err)
	}
	if err := g.rules.SetPersister(blobstore.FilePersister{Path: filepath.Join(s.dir, "rules.json")}); err != nil {
		t.Fatal(err)
	}
	g.catalog = newEnrolledCatalog(g.assets, g.ledger)
	n.compile = newAuthoredRuleCompiler(g.tenant, g.policies, g.rules, g.assets, nil, g.catalog)
	w, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	var inner http.Handler
	n.within(func() {
		inner = newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: g.tenant, Writer: w,
			AdminAuth: newAdminAuthStore(), Registry: connector.NewRegistry(), EnrolledLedger: g.ledger,
			AssetStore: g.assets, RuleStore: g.rules, PolicyStore: g.policies, DeviceStore: g.devices, EnrolledCatalog: g.catalog,
			RecompileAuthoredRules: n.compile, ObservedExclusions: newObservedExclusionStore(0), AuditIngestReceiverToken: "ship-secret"})
	})
	g.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.within(func() { inner.ServeHTTP(w, r) }) })
	n.osGroups = g
	if !s.authored {
		s.authored = true
		for _, tenant := range append([]string{g.tenant}, tenants...) {
			n.author(tenant, rules)
		}
	}
	return n
}

// within runs fn with this process's record of what devices reported.
func (n *osNode) within(fn func()) {
	runtime, fleet := deviceRuntime, fleetDeviceProjectionStore
	deviceRuntime, fleetDeviceProjectionStore = n.runtime, n.fleet
	defer func() { deviceRuntime, fleetDeviceProjectionStore = runtime, fleet }()
	fn()
}

// callAs is an administrator's call, acting in an organization.
func (n *osNode) callAs(tenant, method, path, body string) []byte {
	n.t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("content-type", "application/json")
	}
	r.Header.Set("X-Operate-Tenant", tenant)
	rec := httptest.NewRecorder()
	n.handler.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		n.t.Fatalf("%s %s as %s: %d %s", method, path, tenant, rec.Code, rec.Body)
	}
	return rec.Body.Bytes()
}

// author writes an organization's file server, its SMB, the groups chosen by OS and the rules.
func (n *osNode) author(tenant string, rules []osRule) {
	n.t.Helper()
	server := n.idOf(n.callAs(tenant, "POST", "/admin/assets/endpoints", `{"alias":"file-server","kind":"network","source":"manual","steered":false,"address":"10.0.0.5"}`))
	smb := n.idOf(n.callAs(tenant, "POST", "/admin/assets/services", `{"alias":"smb","ports":[{"protocol":"tcp","port":445}]}`))
	n.callAs(tenant, "POST", "/admin/assets/groups", `{"id":"macs","alias":"Macs","dynamic":{"platform":"macos"}}`)
	n.callAs(tenant, "POST", "/admin/assets/groups", `{"id":"windows","alias":"Windows devices","dynamic":{"platform":"windows"}}`)
	for _, r := range rules {
		n.callAs(tenant, "POST", "/admin/rules", `{"plane":"east_west","direction":"outbound","priority":`+jsonNumber(r.priority)+
			`,"source":["`+r.source+`"],"destination":["`+server+`"],"service_id":"`+smb+`","action":{"access":"`+r.access+`"}}`)
	}
}

// enrol enrols a device into an organization; the catalog follows it as after any administrator's change.
func (n *osNode) enrol(tenant, device string) {
	n.t.Helper()
	if _, err := n.ledger.EnrollGroup(device, tenant, "", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
		n.t.Fatal(err)
	}
	n.within(func() { n.catalog.follow("") })
}

// decides checks the rule in force for a device of an organization, read from the rules this process compiled.
func (n *osNode) decides(step, tenant, device string, want int) {
	n.t.Helper()
	if got := osWinner(n.t, n.policies, tenant, device); got != want {
		n.t.Fatalf("%s: %s of %s matched the rule at %d, want %d", step, device, tenant, got, want)
	}
}

// readsHistory gives this process the device states its organization's history holds, as start-up does once it has
// read them, and lets everything that waits for them run.
func (n *osNode) readsHistory(rows []map[string]any) {
	n.t.Helper()
	n.within(func() {
		n.fleet.Seed(rows)
		n.catalog.follow("")
	})
}

// promote does what a standby does when it is elected, before it serves or compiles anything.
func (n *osNode) promote() {
	n.t.Helper()
	e := &cpLeaderElector{}
	configureInventoryPromotion(e, "postgres", n.ledger)
	configureAuthoredPromotion(e, n.rules, n.assets, n.compile)
	if err := e.prepareLeadership(); err != nil {
		n.t.Fatalf("promotion: %v", err)
	}
}

// historyRow is a device state as the history holds it.
func historyRow(tenant, device, os string, at time.Time) map[string]any {
	stamp := at.UTC().Format(time.RFC3339Nano)
	return map[string]any{"tenant_id": tenant, "device_id": device, "os": os, "timestamp": stamp,
		"runtime_observed_at": map[string]any{"os": stamp}}
}

// R8-1. A Mac denied for what it reported is denied by the first rules a control plane started afresh compiles —
// in the node's own organization or a customer's, and however many newer rows other devices left in the history —
// and after the history is read, with no new report from the device.
func TestADecidedOSOutlivesARestart(t *testing.T) {
	const customer = "tenant_customer_r81"
	for _, c := range []struct {
		name    string
		tenant  func(node string) string
		history func(node, tenant, device string, reported time.Time) []map[string]any
	}{
		{"the node's own organization, one row in the history",
			func(node string) string { return node },
			func(node, tenant, device string, reported time.Time) []map[string]any {
				return []map[string]any{historyRow(tenant, device, "macOS 26.1", reported)}
			}},
		{"a customer's organization, whose rows the history search does not read",
			func(string) string { return customer },
			func(node, tenant, device string, reported time.Time) []map[string]any { return nil }},
		{"the node's own organization, 2,000 newer rows of 100 other devices",
			func(node string) string { return node },
			func(node, tenant, device string, reported time.Time) []map[string]any {
				rows := make([]map[string]any, 0, 2000)
				for i := 0; i < 2000; i++ {
					rows = append(rows, historyRow(tenant, fmt.Sprintf("pc-81%02d", i%100), "Windows 11", reported.Add(time.Duration(i+1)*time.Second)))
				}
				return rows
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			stores := newOSStores(t)
			first := stores.start(denyMacsAndWindows, customer)
			tenant := c.tenant(first.tenant)
			first.enrol(tenant, "pc-8001")
			first.decides("before any report", tenant, "pc-8001", 20)
			reported := time.Now()
			first.macReport("pc-8001", "macOS 26.1")
			first.decides("the Mac reported", tenant, "pc-8001", 10)

			restarted := stores.start(denyMacsAndWindows)
			restarted.decides("started again, before the history is read", tenant, "pc-8001", 10)
			restarted.readsHistory(c.history(restarted.tenant, tenant, "pc-8001", reported))
			restarted.decides("started again, the history read", tenant, "pc-8001", 10)
		})
	}
}

// R8-1. A standby that read the ledger before the leader heard a Mac report its OS denies the Mac from the moment it
// is promoted, with no new report.
func TestAPromotedControlPlaneDeniesWhatItsLeaderDecided(t *testing.T) {
	stores := newOSStores(t)
	leader := stores.start(denyMacsAndWindows)
	leader.enrol(leader.tenant, "pc-8101")
	standby := stores.start(denyMacsAndWindows)
	standby.decides("the standby started", standby.tenant, "pc-8101", 20)

	leader.macReport("pc-8101", "macOS 26.1")
	leader.decides("the leader heard the Mac", leader.tenant, "pc-8101", 10)

	standby.promote()
	standby.decides("promoted", standby.tenant, "pc-8101", 10)
}

// R8-2. A device removed and permitted to enrol again is no longer the Mac an allow was for: the deny below it stands
// after a restart, after a promotion, after the history of its earlier registration is read, after its earlier
// registration's report arrives late from an Edge and after the OS that registration was made with is read again —
// and only its new registration's own report allows it again.
func TestARegistrationMadeAgainIsNotAllowedByTheOneBefore(t *testing.T) {
	allowMacsOnly := []osRule{{10, "macs", "allow"}, {20, "*", "deny"}}
	stores := newOSStores(t)
	edge := newOperatorEdge(t, "edge-r82")
	first := stores.start(allowMacsOnly)
	edge.speaksFor(first.tenant)
	first.enrol(first.tenant, "pc-8201")
	reported := time.Now()
	first.macRegisters("pc-8201", "macOS")
	first.macReport("pc-8201", "macOS 26.1")
	first.decides("the Mac reported", first.tenant, "pc-8201", 10)
	earlier, _ := first.ledger.EntryFor("pc-8201")

	first.call("DELETE", "/admin/enrolled-devices/pc-8201", "")
	first.call("POST", "/admin/enrolled-devices/pc-8201/allow-reenrolment", "")
	first.decides("enrolled again", first.tenant, "pc-8201", 20)
	first.readsHistory([]map[string]any{historyRow(first.tenant, "pc-8201", "macOS 26.1", reported)})
	first.decides("the earlier registration's history read", first.tenant, "pc-8201", 20)

	standby := stores.start(allowMacsOnly)
	restarted := stores.start(allowMacsOnly)
	restarted.decides("started again", restarted.tenant, "pc-8201", 20)
	restarted.readsHistory([]map[string]any{historyRow(restarted.tenant, "pc-8201", "macOS 26.1", reported)})
	restarted.decides("started again, the history read", restarted.tenant, "pc-8201", 20)
	standby.promote()
	standby.decides("a standby promoted", standby.tenant, "pc-8201", 20)

	late := deviceState(restarted.tenant, "pc-8201", "macOS 26.1", earlier.Registration, earlier.ReenrolmentNonce, reported)
	if got := edge.ship(restarted.handler, late); got[0] != http.StatusAccepted {
		t.Fatalf("the late report was answered %d", got[0])
	}
	restarted.decides("the earlier registration's report arrived late", restarted.tenant, "pc-8201", 20)

	restarted.macReport("pc-8201", "macOS 26.1")
	restarted.decides("the new registration reported", restarted.tenant, "pc-8201", 10)
}

// macRegisters is the registration a device sends, with an OS in it, from the device itself.
func (g *osGroups) macRegisters(device, os string) {
	g.t.Helper()
	body, _ := json.Marshal(map[string]any{"id": device, "tenant_id": g.tenant, "device_trust_level": "managed",
		"status": "active", "agent_version": "0.5.2", "hostname": device, "os": os})
	rec := httptest.NewRecorder()
	g.handler.ServeHTTP(rec, verified(g.t, httptest.NewRequest(http.MethodPost, "/devices/register", bytes.NewReader(body)), device))
	if rec.Code != http.StatusCreated {
		g.t.Fatalf("the registration: %d %s", rec.Code, rec.Body)
	}
}

// operatorEdge is an Edge the operator's Edge CA issued a certificate to, named in the map of the organizations it
// may ship for.
type operatorEdge struct {
	t    *testing.T
	name string
	leaf *x509.Certificate
	ca   *x509.Certificate
}

func newOperatorEdge(t *testing.T, name string) *operatorEdge {
	t.Helper()
	ca, key, caPEM := testAdmissionCA(t)
	roots, authority := auditIngestOperatorRoots.Load(), auditIngestAuthorityMap
	t.Cleanup(func() { auditIngestOperatorRoots.Store(roots); auditIngestAuthorityMap = authority })
	if !setAuditIngestOperatorCAPEM([]byte(caPEM)) {
		t.Fatal("the operator's Edge CA was not loaded")
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &operatorEdge{t: t, name: name, leaf: leaf, ca: ca}
}

// speaksFor names the Edge in the map, for these organizations and no others; none takes the map away.
func (e *operatorEdge) speaksFor(tenants ...string) {
	if len(tenants) == 0 {
		auditIngestAuthorityMap = nil
		return
	}
	auditIngestAuthorityMap = &auditIngestAuthority{byEdge: map[string][]string{e.name: tenants}}
}

// deviceState is a device's state as an Edge ships it: the OS, and the registration its ledger held for the device.
func deviceState(tenant, device, os, registration string, nonce int, at time.Time) map[string]any {
	row := historyRow(tenant, device, os, at)
	row["edge"], row["os_registration"], row["os_reenrolment_nonce"] = "edge-b", registration, nonce
	return row
}

// ship sends device states in one request, as the Edge's shipper does, and returns each one's status.
func (e *operatorEdge) ship(handler http.Handler, states ...map[string]any) []int {
	return shipAs(e.t, handler, &tls.ConnectionState{PeerCertificates: []*x509.Certificate{e.leaf, e.ca},
		VerifiedChains: [][]*x509.Certificate{{e.leaf, e.ca}}}, states...)
}

// shipAs sends device states in one request over a connection that presented the given certificates.
func shipAs(t *testing.T, handler http.Handler, conn *tls.ConnectionState, states ...map[string]any) []int {
	t.Helper()
	records := make([]auditIngestBatchRecord, 0, len(states))
	for _, s := range states {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, auditIngestBatchRecord{Stream: "device_state.log.jsonl", Record: raw})
	}
	body, _ := json.Marshal(auditIngestBatch{Records: records})
	r := httptest.NewRequest(http.MethodPost, auditIngestBatchPath, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer ship-secret")
	r.TLS = conn
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("the shipment: %d %s", rec.Code, rec.Body)
	}
	var answer auditIngestBatchAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	out := make([]int, 0, len(answer.Results))
	for _, r := range answer.Results {
		out = append(out, r.Status)
	}
	return out
}
