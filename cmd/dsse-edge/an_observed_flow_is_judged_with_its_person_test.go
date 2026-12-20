package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/eastwestobserve"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// observedPersonFixture is an Observations inventory with flows to one database from devices with an assigned
// person, a person in an IdP group, no person that could be determined, and the same subject from another source,
// beside one rule that names a person with their source and an IdP group.
type observedPersonFixture struct {
	handler            http.Handler
	rules              *policyrule.Store
	alice, groupMember eastwestobserve.FlowObservation
}

func newObservedPersonFixture(t *testing.T, access string) *observedPersonFixture {
	t.Helper()
	tenant := testEvaluator().PolicyBundle.TenantID
	rules, assets := policyrule.NewStore(), assetcatalog.NewStore()
	assets.SetBuiltInServices(assetcatalog.BuiltInServices())
	db, err := assets.UpsertEndpoint(assetcatalog.Endpoint{TenantID: tenant, Kind: assetcatalog.KindNetwork, Address: "db.example", Alias: "db", Source: assetcatalog.SourceManual})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Upsert(policyrule.Rule{TenantID: tenant, Plane: policyrule.PlaneEastWest, Direction: policyrule.DirectionOutbound, Name: "Alice and Eng to the database",
		Source: []string{"iduser:alice", "idgroup:Eng"}, People: []model.PersonRef{{Source: "idp-a", Subject: "alice"}}, Destination: []string{db.ID}, ServiceID: "builtin-svc-ssh",
		Action: policyrule.Action{Access: access, Inspection: policyrule.InspectionInspect}}); err != nil {
		t.Fatal(err)
	}
	obs := eastwestobserve.NewStore()
	now := time.Now()
	f := &observedPersonFixture{rules: rules}
	f.alice = obs.ObservePerson(tenant, "dev-alice", "WIN-1\\alice", eastwestobserve.FlowPerson{Subject: "alice", Source: "idp-a"}, "db.example", "ssh", 22, now)
	f.groupMember = obs.ObservePerson(tenant, "dev-bob", "WIN-2\\bob", eastwestobserve.FlowPerson{Subject: "bob", Source: "idp-a", Groups: []string{"Eng"}}, "db.example", "ssh", 22, now)
	obs.ObservePerson(tenant, "dev-shared", "WIN-3\\admin", eastwestobserve.FlowPerson{Unknown: true}, "db.example", "ssh", 22, now)
	obs.ObservePerson(tenant, "dev-kim", "WIN-4\\alice", eastwestobserve.FlowPerson{Subject: "alice", Source: "idp-b"}, "db.example", "ssh", 22, now)
	f.handler = newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: newAdminAuthStore(), PolicyStore: policy.NewStore(nil), RuleStore: rules, AssetStore: assets, EastWestObserveStore: obs})
	return f
}

// uncovered reads the inventory and returns the sources of its uncovered flows, checking that the count shown
// before full enforcement counts the same flows.
func (f *observedPersonFixture) uncovered(t *testing.T) map[string]bool {
	t.Helper()
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, httptest.NewRequest("GET", "/admin/east-west/observations", nil))
	var body struct {
		Observations []eastwestobserve.FlowObservation `json:"observations"`
		Convergence  eastwestobserve.Convergence       `json:"convergence"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 {
		t.Fatalf("inventory: %d %s", w.Code, w.Body)
	}
	out := map[string]bool{}
	for _, o := range body.Observations {
		if !o.Covered {
			out[o.Source] = true
		}
	}
	if body.Convergence.UncoveredFlows != len(out) || body.Convergence.CoveredFlows != len(body.Observations)-len(out) {
		t.Fatalf("convergence %+v does not count the rows' coverage %v", body.Convergence, out)
	}
	return out
}

// An allow naming a person with their source, and an IdP group, decides the flows of that person and that group's
// members: they are covered and not counted against full enforcement. A flow whose person is unknown, and the same
// subject from another source, are not admitted by it, so they stay uncovered.
func TestAnObservedFlowIsCoveredByARuleNamingItsPerson(t *testing.T) {
	uncovered := newObservedPersonFixture(t, policyrule.AccessAllow).uncovered(t)
	if uncovered["dev-alice"] || uncovered["dev-bob"] {
		t.Fatalf("a flow an allow naming its person (or its group) decides is listed as uncovered: %v", uncovered)
	}
	if !uncovered["dev-shared"] {
		t.Fatal("an allow naming people covered a flow whose person is unknown")
	}
	if !uncovered["dev-kim"] {
		t.Fatal("an allow naming idp-a's alice covered idp-b's alice")
	}
	if len(uncovered) != 2 {
		t.Fatalf("uncovered = %v", uncovered)
	}
}

// A deny naming people also decides a flow whose person is unknown (it cannot be stepped around), so that flow is
// covered too.
func TestAnObservedFlowWithAnUnknownPersonIsCoveredByADenyNamingPeople(t *testing.T) {
	uncovered := newObservedPersonFixture(t, policyrule.AccessDeny).uncovered(t)
	if uncovered["dev-shared"] || uncovered["dev-alice"] || uncovered["dev-bob"] {
		t.Fatalf("flows a deny naming people decides are listed as uncovered: %v", uncovered)
	}
	if !uncovered["dev-kim"] {
		t.Fatal("a deny naming idp-a's alice by source decided idp-b's alice")
	}
}

// Adopt writes an allow for Any. It must not be written for a flow a rule naming people already decides.
func TestAdoptDoesNotWriteAnAnyAllowForAFlowARuleNamingPeopleDecides(t *testing.T) {
	f := newObservedPersonFixture(t, policyrule.AccessAllow)
	before := len(f.rules.List(testEvaluator().PolicyBundle.TenantID, policyrule.PlaneEastWest))
	raw, _ := json.Marshal(map[string]any{"observation_ids": []string{f.alice.ObservationID, f.groupMember.ObservationID}})
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, httptest.NewRequest("POST", "/admin/east-west/observations/adopt", strings.NewReader(string(raw))))
	var result struct {
		Created []string `json:"created"`
		Skipped []string `json:"skipped_covered"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != 200 {
		t.Fatalf("adopt: %d %s", w.Code, w.Body)
	}
	if len(result.Created) != 0 || len(result.Skipped) != 2 {
		t.Fatalf("adopt wrote %v and skipped %v; want nothing written for flows a rule naming people decides", result.Created, result.Skipped)
	}
	if after := len(f.rules.List(testEvaluator().PolicyBundle.TenantID, policyrule.PlaneEastWest)); after != before {
		t.Fatalf("rules %d -> %d", before, after)
	}
}

// The person reaches the control plane's inventory through an Edge's report, and the latest sighting names them.
func TestAnObservedFlowsPersonTravelsInTheReport(t *testing.T) {
	r, err := newObservationReporter(nil)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	r.eastWestFlowPerson("a", "dev-1", "WIN-1\\alice", eastwestobserve.FlowPerson{Unknown: true}, "db", "ssh", 22, t0)
	r.eastWestFlowPerson("a", "dev-1", "WIN-1\\alice", eastwestobserve.FlowPerson{Subject: "alice", Source: "idp-a", Groups: []string{"Eng"}}, "db", "ssh", 22, t0.Add(time.Minute))
	var flows []eastwestobserve.FlowObservation
	for _, o := range r.eastWest["a"] {
		flows = append(flows, o)
	}
	cp := eastwestobserve.NewStore()
	if _, err := cp.ApplyReport(t.Context(), "a", "edge", 1, flows, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got := cp.List("a")
	if len(got) != 1 || got[0].PersonSubject != "alice" || got[0].PersonSource != "idp-a" || got[0].PersonUnknown || strings.Join(got[0].PersonGroups, ",") != "Eng" {
		t.Fatalf("the control plane's inventory lost the person: %+v", got)
	}
}

// The request the inventory asks the rules with is the one the decision was asked with.
func TestAnObservedFlowsRequestCarriesThePersonTheDecisionSaw(t *testing.T) {
	steered := model.DecisionRequest{SteeredPersonSubject: "alice", SteeredPersonSource: "idp-a", UserGroups: []string{"Eng"}}
	o := eastwestobserve.FlowObservation{Source: "dev-1", Destination: "db", ServiceFamily: "ssh", Port: 22}
	p := observedFlowPerson(steered)
	o.PersonSubject, o.PersonSource, o.PersonGroups, o.PersonUnknown = p.Subject, p.Source, p.Groups, p.Unknown
	req := observedFlowRequest(o)
	if req.SteeredPersonSubject != "alice" || req.SteeredPersonSource != "idp-a" || req.SteeredPersonUnknown || strings.Join(req.UserGroups, ",") != "Eng" || req.DeviceID != "dev-1" {
		t.Fatalf("request = %+v", req)
	}
	unknown := observedFlowPerson(model.DecisionRequest{SteeredPersonUnknown: true})
	if req := observedFlowRequest(eastwestobserve.FlowObservation{Source: eastwestobserve.SourceAny, PersonUnknown: unknown.Unknown}); !req.SteeredPersonUnknown || req.DeviceID != "" {
		t.Fatalf("an unknown person must stay unknown: %+v", req)
	}
	if req := observedFlowRequest(eastwestobserve.FlowObservation{Source: "dev-1"}); req.SteeredPersonUnknown || req.SteeredPersonSubject != "" {
		t.Fatalf("a row recorded before the person was kept must name no person: %+v", req)
	}
}

// The steer-mux OPEN records the person the decision saw on the observed flow: the one assigned to the device's OS
// account, with their source and groups. This drives the production server.
func TestTheSteerMuxRecordsTheAssignedPersonOnAnObservedFlow(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:5986") // WinRM over HTTPS: a lateral service on a loopback address
	if err != nil {
		t.Skipf("the WinRM port is in use on this machine: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, e := ln.Accept()
		if e == nil {
			defer conn.Close()
			conn.Write([]byte("ok"))
		}
	}()
	bundle := model.PolicyBundle{TenantID: personTestTenant}
	policies := []model.Policy{{ID: "allow-all", TenantID: personTestTenant, Status: "active", Priority: 100, Action: model.PolicyAction{Decision: "allow"}}}
	devices := devicestore.NewStore()
	if _, err := devices.Register(model.Device{ID: "dev-carol", TenantID: personTestTenant, DeviceTrustLevel: "managed"}, bundle, time.Now()); err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	obs := eastwestobserve.NewStore()
	handler := newServerWithConfig(serverConfig{Writer: writer, Evaluator: decision.Evaluator{PolicyBundle: bundle, Policies: policies}, PolicyStore: policy.NewStore(policies), DeviceStore: devices, HumanIdentities: personTestDirectory(), EastWestObserveStore: obs})
	authTestAssign(t, theIdPRegistry.Load(), personTestTenant, "dev-carol", "carol-subject", "corp")
	req := httptest.NewRequest(http.MethodConnect, "/steer-mux", nil)
	cert := leafWithCN(t, "dev-carol")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	req.Header.Set(postureHeaderEncryption, "true")
	req.Header.Set(postureHeaderFirewall, "true")
	w := newHijackableCONNECTResponseWriter()
	done := make(chan struct{})
	go func() { defer close(done); handler.ServeHTTP(w, req) }()
	defer func() {
		w.close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("mux did not finish")
		}
	}()
	w.clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(w.clientConn)
	if response, err := http.ReadResponse(reader, req); err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("mux did not open: %v", err)
	}
	if err := authTestFrame(w.clientConn, 1, 0, []byte(ln.Addr().String()+"\x00u=WIN-1\\carol a=local-test op="+testAuthPrincipal+" ls="+testAuthSession)); err != nil {
		t.Fatal(err)
	}
	_ = w.clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		header := make([]byte, 9)
		if _, e := io.ReadFull(reader, header); e != nil {
			break
		}
		body := make([]byte, binary.BigEndian.Uint32(header[5:]))
		if _, e := io.ReadFull(reader, body); e != nil || header[4] == 2 || strings.Contains(string(body), "ok") {
			break
		}
	}
	got := obs.List(personTestTenant)
	if len(got) != 1 || got[0].Source != "dev-carol" || got[0].PersonSubject != "carol-subject" || got[0].PersonSource != "corp" || got[0].PersonUnknown || strings.Join(got[0].PersonGroups, ",") != "Contractors" {
		t.Fatalf("observed flow = %+v, want carol-subject from corp in Contractors", got)
	}
}
