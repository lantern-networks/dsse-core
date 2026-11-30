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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/grantstore"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// Fifteenth review of 2026-11-20, P2: the fleet's credential — a secret every Edge holds — was answered on every route
// its permissions reached, and changed the operator's steering exclusions, issued signed device profiles and renewed
// connectors' credentials. It is answered on the routes Edges call and refused on every other, whatever it is given.
func TestTheFleetIsAnsweredOnTheRoutesEdgesCallAlone(t *testing.T) {
	ev := testEvaluator()
	useTheFleetCredentialForTest(t, "the-fleets-secret", ev.PolicyBundle.TenantID) // every permission there is
	handler := newServerWithConfig(serverConfig{Evaluator: ev, AdminAuth: newAdminAuthStore()})
	ask := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer the-fleets-secret")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	for _, refused := range []struct{ method, path, body string }{
		{"POST", "/admin/steer-exclusions", `{"pattern":"example.com"}`},
		{"POST", "/admin/enrolled-devices", `{"identity":"laptop"}`},
		{"POST", "/admin/api-tokens", `{"name":"x","role":"admin"}`},
		{"GET", "/admin/admins", ``},
	} {
		rec := ask(refused.method, refused.path, refused.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "routes Edges call") {
			t.Errorf("%s %s answered the fleet's credential: %d %s", refused.method, refused.path, rec.Code, rec.Body)
		}
	}
	for _, call := range []struct{ method, path string }{
		{"GET", "/admin/config-bundle"},
		{"GET", "/admin/steer-exclusions"},
		{"GET", "/admin/revocations"},
	} {
		if rec := ask(call.method, call.path, ""); strings.Contains(rec.Body.String(), "routes Edges call") {
			t.Errorf("%s %s, a route Edges call, refused the fleet's credential: %d", call.method, call.path, rec.Code)
		}
	}
	for _, call := range edgeControlPlaneCalls {
		if !fleetMayCall(call.Method, call.Path) {
			t.Errorf("%s %s is listed and not answered", call.Method, call.Path)
		}
	}
	if fleetMayCall("POST", "/admin/config-versions") || fleetMayCall("POST", "/admin/steer-exclusions") {
		t.Error("an administrator's write is answered to the fleet")
	}
	// The fleet holds the permissions of the routes it calls, and no other.
	if !reflect.DeepEqual(fleetCredentialScopes, edgeControlPlaneScopes()) {
		t.Errorf("the fleet holds %v, and the routes Edges call need %v", fleetCredentialScopes, edgeControlPlaneScopes())
	}
}

// machineDoorForTest is a TLS listener that trusts the operator's Edge CA and another CA — an organization's device
// CA, say — as a deployment's listener does, and a way to make a client certificate under either.
func machineDoorForTest(t *testing.T, mux *http.ServeMux) (string, func(cn string, foreign bool) *http.Client) {
	t.Helper()
	ca, caKey, caPEM := testAdmissionCA(t)
	oldRoots := auditIngestOperatorRoots.Load()
	if !setAuditIngestOperatorCAPEM([]byte(caPEM)) {
		t.Fatal("the operator's Edge CA was not loaded")
	}
	t.Cleanup(func() { auditIngestOperatorRoots.Store(oldRoots) })
	foreignCA, foreignKey, _ := testAdmissionCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	pool.AddCert(foreignCA)
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL, func(cn string, foreign bool) *http.Client {
		issuer, issuerKey := ca, caKey
		if foreign {
			issuer, issuerKey = foreignCA, foreignKey
		}
		cfg := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &key.PublicKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der, issuer.Raw}, PrivateKey: key}}
		return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	}
}

// Fifteenth review of 2026-11-20, P1: the grant report took any certificate the listener verified and recorded its
// grants for any organization; the connector report, the delegated revocations and the authentication results told
// an Edge named in the map by its name alone. Where the map names the Edges, an Edge is one the operator's Edge CA
// issued, at every machine door, and a grant report is of the organizations that Edge serves, grant by grant.
func TestEveryMachineDoorTakesOnlyTheOperatorsEdges(t *testing.T) {
	oldAuthority := auditIngestAuthorityMap
	auditIngestAuthorityMap = &auditIngestAuthority{byEdge: map[string][]string{"edge-a": {"Acme"}}}
	t.Cleanup(func() { auditIngestAuthorityMap = oldAuthority })
	grants := grantstore.NewStore()
	var seen []bool
	mux := http.NewServeMux()
	registerGrantReportRoute(mux, grants, nil, "", false)
	mux.HandleFunc("GET /who", func(w http.ResponseWriter, r *http.Request) {
		shipper, verified := auditIngestShipperFrom(r, nil)
		seen = append(seen, verified && edgeMayShipForTenant(shipper, "Acme"))
		w.WriteHeader(http.StatusNoContent)
	})
	url, clientFor := machineDoorForTest(t, mux)

	// The rule is in the one function every machine door reads the sender with.
	for _, foreign := range []bool{true, false} {
		resp, err := clientFor("edge-a", foreign).Get(url + "/who")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if len(seen) != 2 || seen[0] || !seen[1] {
		t.Fatalf("a certificate another CA issued under an Edge's name was taken for it, or the Edge was not: %v", seen)
	}

	now := time.Now()
	report := func(client *http.Client, tenants ...string) int {
		t.Helper()
		var body struct {
			Grants []grantstore.Grant `json:"grants"`
		}
		for i, tenant := range tenants {
			g := accessIngestGrant("grant-"+tenant+string(rune('a'+i)), now)
			g.TenantID = tenant
			body.Grants = append(body.Grants, g)
		}
		raw, _ := json.Marshal(body)
		resp, err := client.Post(url+"/grant-report", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := report(clientFor("edge-a", true), "Acme"); code != http.StatusForbidden {
		t.Errorf("a grant report under an Edge's name from another CA was answered %d", code)
	}
	if code := report(clientFor("edge-a", false), "Acme", "Other"); code != http.StatusForbidden {
		t.Errorf("a grant report naming an organization the Edge does not serve was answered %d", code)
	}
	if n := len(grants.List("Acme")) + len(grants.List("Other")); n != 0 {
		t.Fatalf("a refused report recorded %d grant(s)", n)
	}
	if code := report(clientFor("edge-a", false), "Acme"); code == http.StatusForbidden {
		t.Error("the Edge's report of its own organization's grants was refused")
	}
}

// Fifteenth review of 2026-11-20, P2: with the control planes given as a list and no data addresses, the report was
// sent to the leading control plane's admin listener, which does not serve it, and was answered 404 for as long as it
// was sent. The door is a fixed https address or the leading region's data address, and without either the Edge
// does not enrol. Neither an http address nor a redirect is a door.
func TestTheMachineDoorIsAnHTTPSAddressGivenForIt(t *testing.T) {
	oldSelector, oldData := controlChannelSelector.Load(), cpDataEndpoints.Load()
	t.Cleanup(func() { controlChannelSelector.Store(oldSelector); cpDataEndpoints.Store(oldData) })
	controlChannelSelector.Store(nil)
	cpDataEndpoints.Store(nil)

	if (&enrolmentCPReporter{url: "https://cp.example", machineClient: http.DefaultClient}).hasMachineDoor() {
		t.Error("the control plane's address alone was taken for a machine door")
	}
	if (&enrolmentCPReporter{machineURL: "http://cp.example/enrolment-report", machineClient: http.DefaultClient}).hasMachineDoor() {
		t.Error("an http address was taken for a machine door")
	}
	if !(&enrolmentCPReporter{machineURL: "https://cp.example/enrolment-report", machineClient: http.DefaultClient}).hasMachineDoor() {
		t.Error("an https address was not taken for a machine door")
	}

	setCPDataEndpoints("home=http://cp-data.example;away=https://cp-away.example")
	if m := cpDataEndpoints.Load(); m == nil || len(*m) != 1 || (*m)["away"] == "" {
		t.Fatalf("the data addresses kept an http one, or lost the https one: %v", m)
	}
	cpDataEndpoints.Store(nil)
	setCPDataEndpoints("home=http://cp-data.example")
	if cpDataEndpoints.Load() != nil {
		t.Fatal("a list of http data addresses was kept")
	}

	// An Edge without its certificate's client sends nothing, wherever the door is.
	if err := (&enrolmentCPReporter{url: "https://cp.example", machineURL: "https://cp.example/enrolment-report"}).
		post(context.Background(), enrolmentReport{Identity: "laptop", TenantID: "org"}); err != errNoMachineDoor {
		t.Fatalf("a report was sent without the Edge's certificate: %v", err)
	}

	// Nothing is sent to an http address, however it was given.
	plain := map[string]string{"home": "http://cp-data.example"}
	cpDataEndpoints.Store(&plain)
	controlChannelSelector.Store(&cpEndpointSelector{current: "https://cp-admin.example", currentRegion: "home"})
	if err := (&enrolmentCPReporter{url: "https://cp-admin.example", machineClient: http.DefaultClient, followsTheLeader: true}).
		post(context.Background(), enrolmentReport{Identity: "laptop", TenantID: "org"}); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("a report was sent to an http address: %v", err)
	}
	controlChannelSelector.Store(nil)
	cpDataEndpoints.Store(nil)

	// A redirect is not the door's answer: the report stays to be sent again.
	var redirected, taken int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/enrolment-report" {
			redirected++
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		taken++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	rep := &enrolmentCPReporter{url: srv.URL, machineURL: srv.URL + "/enrolment-report",
		machineClient: machineDoorClient(srv.Client().Transport), outboxPath: filepath.Join(t.TempDir(), "outbox.jsonl")}
	if err := rep.post(context.Background(), enrolmentReport{Identity: "laptop", TenantID: "org"}); err == nil {
		t.Fatal("a redirect settled the report")
	}
	if redirected != 1 || taken != 0 {
		t.Fatalf("the redirect was followed: %d redirect(s), %d answer(s) elsewhere", redirected, taken)
	}
	rep.Report(enrolmentReport{Identity: "tablet", TenantID: "org"})
	if raw, err := os.ReadFile(rep.outboxPath); err != nil || !strings.Contains(string(raw), "tablet") {
		t.Fatalf("a report answered with a redirect was not kept to send again: %v", err)
	}
}

// Fifteenth review of 2026-11-20, P2: the leading control plane's admin listener does not serve the machine door. With
// the control planes given as a list and no data addresses, nothing is sent there — the Edge refuses before the
// spend instead (hasMachineDoor), and a report already queued waits for a door.
func TestTheAdminListenerIsNoMachineDoor(t *testing.T) {
	var asked int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	oldSelector, oldData := controlChannelSelector.Load(), cpDataEndpoints.Load()
	t.Cleanup(func() { controlChannelSelector.Store(oldSelector); cpDataEndpoints.Store(oldData) })
	controlChannelSelector.Store(&cpEndpointSelector{current: srv.URL, currentRegion: "home"})
	cpDataEndpoints.Store(nil)
	rep := &enrolmentCPReporter{url: srv.URL, machineClient: machineDoorClient(srv.Client().Transport), followsTheLeader: true,
		outboxPath: filepath.Join(t.TempDir(), "outbox.jsonl")}
	if err := rep.post(context.Background(), enrolmentReport{Identity: "laptop", TenantID: "org"}); err != errNoMachineDoor {
		t.Fatalf("with no data address the report went somewhere: %v", err)
	}
	rep.Report(enrolmentReport{Identity: "tablet", TenantID: "org"})
	if asked != 0 {
		t.Fatalf("the leading control plane's admin listener was sent %d report(s)", asked)
	}
	if raw, err := os.ReadFile(rep.outboxPath); err != nil || !strings.Contains(string(raw), "tablet") {
		t.Fatalf("the report was not kept for a door: %v", err)
	}
}

// Fifteenth review of 2026-11-20, P2, on a real PostgreSQL: the issuers' table took a claim of no organization, and
// counted one carried over at the start. A claim names its organization here as on a control plane's ledger.
func TestAClaimOfNoOrganizationIsNotTakenOnPostgres(t *testing.T) {
	ctx := context.Background()
	db := stateRowTablesForTest(t)
	table := claimTableForTest(t, db)
	if ok, _, err := table.ClaimIdentity(ctx, "", "printer", "", 0); ok || err == nil {
		t.Fatalf("a claim of no organization was taken: %v %v", ok, err)
	}
	if ok, _, err := table.ClaimIdentity(ctx, "  ", "printer", "", 0); ok || err == nil {
		t.Fatalf("a claim of a blank organization was taken: %v %v", ok, err)
	}
	var n int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM enrolled_identity_claims WHERE identity = 'printer'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("a claim of no organization was written: %d %v", n, err)
	}
	// The claims offered as the issuer starts leave out a device of no organization — one seeded before
	// organizations were named — and do not count it carried over.
	carried, err := table.BackfillClaims(ctx, []enrolledinventory.IdentityClaim{{TenantID: "", Identity: "printer"},
		{TenantID: "org", Identity: "laptop"}})
	if err != nil || carried != 1 {
		t.Fatalf("the claims offered at the start: %d carried over, %v", carried, err)
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM enrolled_identity_claims WHERE tenant_id = ''").Scan(&n); err != nil || n != 0 {
		t.Fatalf("a claim of no organization was carried over: %d %v", n, err)
	}
	if ok, _, err := table.ClaimIdentity(ctx, "org", "printer", "", 0); !ok || err != nil {
		t.Fatalf("an organization's claim was refused: %v %v", ok, err)
	}
}

// Sixteenth and seventeenth reviews of 2026-11-20, P1: without the map, a device's certificate its organization's CA
// issued was taken for that organization's authentication grants; and then any certificate the operator's Edge CA
// issued — the management listener's own among them — for every organization's. A grant is the record of a ceremony
// an Edge ran, and an Edge is one the map names, by a certificate the operator's Edge CA issued.
func TestAGrantIsReportedByAnEdgeOnly(t *testing.T) {
	oldAuthority := auditIngestAuthorityMap
	auditIngestAuthorityMap = nil
	t.Cleanup(func() { auditIngestAuthorityMap = oldAuthority })
	dir := t.TempDir()
	orgCA := makeTestCA(t, dir, "org-device-ca", 93)
	reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{"org": orgCA.pemPath}))
	if err != nil {
		t.Fatal(err)
	}
	edgeCA, edgePool := theOperatorsEdgeCAForTest(t)
	grants := grantstore.NewStore()
	mux := http.NewServeMux()
	registerGrantReportRoute(mux, grants, reg, "", false)
	report := func(chains [][]*x509.Certificate) int {
		t.Helper()
		g := accessIngestGrant("grant-org", time.Now())
		g.TenantID = "org"
		raw, _ := json.Marshal(map[string]any{"grants": []grantstore.Grant{g}})
		req := httptest.NewRequest(http.MethodPost, "/grant-report", bytes.NewReader(raw))
		req.TLS = &tls.ConnectionState{PeerCertificates: chains[0][:1], VerifiedChains: chains}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	device := leafSignedBy(t, orgCA, "laptop", reg.Pool)
	if code := report(device); code != http.StatusForbidden {
		t.Fatalf("a device's certificate reported its organization's grants: %d", code)
	}
	management := leafSignedBy(t, edgeCA, "management", edgePool)
	if code := report(management); code != http.StatusForbidden {
		t.Fatalf("without the map, a certificate the operator's Edge CA issued reported grants: %d", code)
	}
	if n := len(grants.List("org")); n != 0 {
		t.Fatalf("a refused report recorded %d grant(s)", n)
	}
	auditIngestAuthorityMap = &auditIngestAuthority{byEdge: map[string][]string{"edge-a": {"org"}}}
	if code := report(management); code != http.StatusForbidden {
		t.Fatalf("a certificate the map does not name reported grants: %d", code)
	}
	if code := report(leafSignedBy(t, edgeCA, "edge-a", edgePool)); code == http.StatusForbidden {
		t.Fatal("the Edge the map names was refused")
	}
}

// Sixteenth review of 2026-11-20, P2: data addresses with one fixed control plane, or for regions the control-plane
// list does not name, never resolved to a door, and the Edge spent the token on an enrolment it could not report. The
// door follows leadership only where every region of the list has a data address — by region, whatever its case.
func TestTheDataAddressesAreADoorOnlyForTheRegionsOfTheList(t *testing.T) {
	oldSelector, oldData := controlChannelSelector.Load(), cpDataEndpoints.Load()
	t.Cleanup(func() { controlChannelSelector.Store(oldSelector); cpDataEndpoints.Store(oldData) })
	cpDataEndpoints.Store(nil)
	setCPDataEndpoints("home=https://cp-home.example")
	if theDataAddressesFollowTheLeader(nil) {
		t.Error("data addresses with one fixed control plane were taken for a door")
	}
	if theDataAddressesFollowTheLeader(&cpEndpointSelector{regions: []string{"home", "away"}}) {
		t.Error("a list with a region that has no data address was taken for a door")
	}
	if theDataAddressesFollowTheLeader(&cpEndpointSelector{regions: []string{"elsewhere"}}) {
		t.Error("a list of regions the data addresses do not name was taken for a door")
	}
	sel := &cpEndpointSelector{regions: []string{"Home"}, currentRegion: "Home"}
	if !theDataAddressesFollowTheLeader(sel) {
		t.Fatal("a list whose every region has a data address was not taken for a door")
	}
	controlChannelSelector.Store(sel)
	if got := controlChannelCurrentDataURL(); got != "https://cp-home.example" {
		t.Fatalf("the leading region's data address, named in another case, was not found: %q", got)
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "followsTheLeader: theDataAddressesFollowTheLeader(cpEndpointSel),") {
		t.Fatal("the start does not decide the door by theDataAddressesFollowTheLeader")
	}
}

// Sixteenth review of 2026-11-20, P2: an Edge serving one organization reported every organization's grants the
// configuration carried, and the control plane — rightly — refused the whole report, this Edge's own grants with it.
// What the control plane gave is not sent back, and each organization is sent apart.
func TestAnEdgeReportsTheGrantsTheControlPlaneDoesNotHold(t *testing.T) {
	now := time.Now().UTC()
	store := grantstore.NewStore()
	received, sent := map[string]int{}, map[string]int{}
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Grants []grantstore.Grant `json:"grants"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, g := range body.Grants {
			sent[g.GrantID]++
		}
		for _, g := range body.Grants {
			if g.TenantID != "acme" {
				w.WriteHeader(http.StatusForbidden) // the control plane takes this Edge's organization only
				return
			}
		}
		for _, g := range body.Grants {
			received[g.GrantID]++
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer cp.Close()
	// Another organization's grant, as the configuration carried it.
	other := accessIngestGrant("theirs", now)
	other.TenantID = "other"
	if _, _, err := applyGrantBundleEvidence(store, &grantBundle{Grants: []grantstore.Grant{other}, Complete: true}, now, false); err != nil {
		t.Fatal(err)
	}
	// This Edge's own.
	mine := accessIngestGrant("mine", now)
	mine.TenantID = "acme"
	mintedHere(mine)
	if _, err := store.Mint(mine, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	reporter := &grantCPReporter{url: cp.URL + "/grant-report", client: cp.Client(), grants: func() *grantstore.Store { return store }}
	reporter.report(context.Background())
	if received["mine"] != 1 || sent["theirs"] != 0 {
		t.Fatalf("this Edge's own grant was not reported, or the one the configuration carried was sent back: %v %v", received, sent)
	}
	// Taken, it is not sent again; and another organization's grant changed here is sent apart, refused alone.
	store.Revoke("theirs")
	mine2 := accessIngestGrant("mine-2", now)
	mine2.TenantID = "acme"
	mintedHere(mine2)
	if _, err := store.Mint(mine2, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	reporter.report(context.Background())
	if received["mine"] != 1 || received["mine-2"] != 1 {
		t.Fatalf("a refused organization held this Edge's report, or a taken grant was sent again: %v", received)
	}
	// A part of what the control plane holds — one device's refresh — is held too, and not sent back to it.
	part := accessIngestGrant("refreshed", now)
	part.TenantID = "acme"
	if _, _, err := applyGrantPart(store, &grantBundle{Grants: []grantstore.Grant{part}, Complete: true}, now, true, grantsTheAuthorityHolds.Epoch()); err != nil {
		t.Fatal(err)
	}
	reporter.report(context.Background())
	if sent["refreshed"] != 0 {
		t.Fatalf("a grant one device's refresh carried from the control plane was sent back to it: %v", sent)
	}
}

// Sixteenth review of 2026-11-20, P2: an http -audit-ingest-url sent the records, observations and grants in the clear.
// It is refused where it is read.
func TestAFixedMachineDoorIsHTTPS(t *testing.T) {
	for door, ok := range map[string]bool{"": true, "https://cp.example/audit-ingest": true, "HTTPS://cp.example": true,
		"http://cp.example/audit-ingest": false, "cp.example": false} {
		if err := theMachineDoorIsHTTPS(door); (err == nil) != ok {
			t.Errorf("%q: %v", door, err)
		}
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "if err := theMachineDoorIsHTTPS(*auditIngestURL); err != nil {") {
		t.Fatal("the start does not refuse an http machine door")
	}
}

// Seventeenth review of 2026-11-20, P2: the grants and the delegated revocations went on to the fixed address after
// leadership moved to another region, and were made only where a fixed address was given. They follow the leading
// region's data address, as the enrolment and connector reports do.
func TestTheGrantsAndRevocationsFollowTheLeadingRegion(t *testing.T) {
	oldSelector, oldData := controlChannelSelector.Load(), cpDataEndpoints.Load()
	t.Cleanup(func() { controlChannelSelector.Store(oldSelector); cpDataEndpoints.Store(oldData) })
	var leading []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leading = append(leading, r.URL.Path)
		if r.URL.Path == "/delegated-grant-revocations" {
			_ = json.NewEncoder(w).Encode(map[string]string{"tenant_id": "org", "grant_id": "g", "status": "revoked"})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	data := map[string]string{"away": srv.URL}
	cpDataEndpoints.Store(&data)
	controlChannelSelector.Store(&cpEndpointSelector{current: "https://cp-away.example", currentRegion: "away", regions: []string{"away"}})

	store := grantstore.NewStore()
	mine := accessIngestGrant("mine-leading", time.Now().UTC())
	mine.TenantID = "org"
	mintedHere(mine)
	if _, err := store.Mint(mine, time.Hour, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	(&grantCPReporter{url: "https://fixed-home.invalid/grant-report", client: srv.Client(), grants: func() *grantstore.Store { return store }}).
		report(context.Background())
	revoked := model.DelegatedAccessGrant{ID: "g", TenantID: "org", Status: "revoked"}
	if err := (&delegatedRevocationReporter{url: "https://fixed-home.invalid/delegated-grant-revocations", client: srv.Client()}).
		report(context.Background(), revoked); err != nil {
		t.Fatalf("the revocation was not taken at the leading region: %v", err)
	}
	if !slices.Contains(leading, "/grant-report") || !slices.Contains(leading, "/delegated-grant-revocations") {
		t.Fatalf("a report went to the fixed address instead of the leading region's: %v", leading)
	}
	// With no address fixed, the path alone is the door's, and the leading region's is where it goes.
	leading = nil
	if err := (&delegatedRevocationReporter{url: "/delegated-grant-revocations", client: srv.Client()}).
		report(context.Background(), revoked); err != nil || !slices.Contains(leading, "/delegated-grant-revocations") {
		t.Fatalf("a door of data addresses alone was not reported to: %v %v", err, leading)
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`hasMachineDoor := machineClient != nil && (machineURL != "" || theDataAddressesFollowTheLeader(cpEndpointSel))`,
		"authorityClient: authResultMachineClient,",
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("the start does not make the reports where there is a door, or ask the authority with its trust: %q", want)
		}
	}
}

// Seventeenth review of 2026-11-20 asked that a control plane restored from an earlier state be sent the grants it
// lost; the eighteenth found that the same "one grant missing" is also what an organization's erasure, or an
// administrator's deletion, looks like, and sent back, a deleted grant came back. By the lifecycle design of 2026-11-20
// the control plane decides what holds: a grant it once held, and holds no more, is not sent back by an Edge — a
// restored control plane is recovered by its own procedure, and the user authenticates again.
func TestAGrantTheAuthorityOnceHeldIsNotSentAgain(t *testing.T) {
	now := time.Now().UTC()
	store := grantstore.NewStore()
	var sent []string
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Grants []grantstore.Grant `json:"grants"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, g := range body.Grants {
			sent = append(sent, g.GrantID)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer cp.Close()
	mine := accessIngestGrant("kept-here", now)
	mine.TenantID = "org"
	mintedHere(mine)
	if _, err := store.Mint(mine, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	reporter := &grantCPReporter{url: cp.URL + "/grant-report", client: cp.Client(), grants: func() *grantstore.Store { return store }}
	reporter.report(context.Background())
	held, _ := store.ListAllChecked()
	if _, _, err := applyGrantBundleEvidence(store, &grantBundle{Grants: held, Complete: true}, now, false); err != nil {
		t.Fatal(err)
	}
	sent = nil
	reporter.report(context.Background())
	if len(sent) != 0 {
		t.Fatalf("a grant the control plane gave back was sent again: %v", sent)
	}
	// The control plane is restored from an earlier state: its whole set is empty.
	if _, _, err := applyGrantBundleEvidence(store, &grantBundle{Grants: []grantstore.Grant{}, Complete: true}, now, false); err != nil {
		t.Fatal(err)
	}
	reporter.report(context.Background())
	if slices.Contains(sent, "kept-here") {
		t.Fatalf("a grant the control plane held, and holds no more, was sent back to it: %v", sent)
	}
}

// Seventeenth review of 2026-11-20, P2: a data address of "https://" with no host was taken for a door, and the token
// was spent on an enrolment whose report had nowhere to go; and the audit records followed a redirect, whose success
// settled records nobody took. A door is an https address with a host, read the same way everywhere, and a redirect
// is not a delivery.
func TestADoorHasAHostAndARedirectIsNoDelivery(t *testing.T) {
	for addr, ok := range map[string]bool{"https://cp.example": true, "https://cp.example:9443/audit-ingest": true,
		"https://": false, "https:///path": false, "http://cp.example": false, "cp.example": false, "": false,
		// A port that cannot be dialled (eighteenth review of 2026-11-20).
		"https://cp.example:65536": false, "https://cp.example:0": false, "https://cp.example:": false, "https://cp.example:65535": true} {
		if anHTTPSAddress(addr) != ok {
			t.Errorf("%q taken for a door: %v", addr, !ok)
		}
	}
	oldSelector, oldData := controlChannelSelector.Load(), cpDataEndpoints.Load()
	t.Cleanup(func() { controlChannelSelector.Store(oldSelector); cpDataEndpoints.Store(oldData) })
	cpDataEndpoints.Store(nil)
	setCPDataEndpoints("home=https://")
	if cpDataEndpoints.Load() != nil || theDataAddressesFollowTheLeader(&cpEndpointSelector{regions: []string{"home"}}) {
		t.Fatal("a data address with no host was taken for a door")
	}

	var redirected, elsewhere int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/audit-ingest" {
			redirected++
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		elsewhere++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client := auditShipClient(srv.Client().Transport.(*http.Transport).TLSClientConfig)
	resp, err := client.Post(srv.URL+"/audit-ingest", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || redirected != 1 || elsewhere != 0 {
		t.Fatalf("the audit shipper followed a redirect: %d (%d, %d)", resp.StatusCode, redirected, elsewhere)
	}
	if (auditShipRefusal{status: http.StatusTemporaryRedirect}).recordSpecific() {
		t.Fatal("a redirect was taken as a refusal of the record, and the record dropped")
	}
	if src, err := os.ReadFile("audit_ship.go"); err != nil || !strings.Contains(string(src), "client:      auditShipClient(tlsCfg),") {
		t.Fatal("the audit shipper is not given the client that follows no redirect")
	}
}
