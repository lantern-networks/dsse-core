package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// A control plane that signs, with servers registered, devices enrolled and rules written, and an Edge that
// pulls from it. sectionFetches counts the answers the control plane gave for a section.
type controlPlaneWithRegistrations struct {
	server         *httptest.Server
	handler        http.Handler
	token          string // an administrator's, which registers what the control plane holds
	fleet          string // the fleet's, which an Edge pulls with — answered on the routes Edges call alone
	signer         *agentpolicy.Signer
	ledger         *enrolledinventory.Ledger
	sectionFetches *atomic.Int64
}

// serversIn counts the servers among a catalog's endpoints: not the rows it lists for enrolled devices, which it
// carries beside them (a_group_follows_its_enrolled_devices.go).
func serversIn(endpoints []assetcatalog.Endpoint) int {
	n := 0
	for _, e := range endpoints {
		if e.Source != assetcatalog.SourceEnrolled {
			n++
		}
	}
	return n
}

func controlPlaneRegistering(t *testing.T, servers, devices, rules int) controlPlaneWithRegistrations {
	t.Helper()
	withTurns(t, 10*time.Second, 5*time.Second)
	was := edgeIsControlPlane
	edgeIsControlPlane = true
	t.Cleanup(func() { edgeIsControlPlane = was })
	const tenant, token = "operator", "synthetic-sections-token"
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: tenant, TenantID: tenant, Roles: []string{"admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: tenant, TenantID: tenant, TokenHash: adminTokenHash(token), Roles: []string{"admin"},
		Scopes: []string{"admin.policy.read", "admin.endpoints.write", "admin.endpoints.read", "admin.policy.write"}, CreatedByAdminPrincipalID: tenant,
		Status: "active", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	useTheFleetCredentialForTest(t, token+"-fleet", tenant)
	cp := controlPlaneWithRegistrations{token: token, fleet: token + "-fleet", signer: testAgentPolicySigner(t), ledger: enrolledinventory.NewLedger(), sectionFetches: &atomic.Int64{}}
	cp.handler = newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Registry: connector.NewRegistry(), OperatorTenantID: tenant, AdminAuth: auth,
		SiteStore: newDurableAdminSiteStore(t.TempDir() + "/sites.json"), FleetConfigStatus: newFleetConfigStatusStore(time.Second),
		EnrolledLedger: cp.ledger, AgentPolicySigner: cp.signer})
	cp.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/config-section-page" {
			cp.sectionFetches.Add(1)
		}
		cp.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(cp.server.Close)
	for i := 0; i < servers; i++ {
		cp.registerServer(t, i)
	}
	for i := 0; i < devices; i++ {
		if _, err := cp.ledger.EnrollDeviceForTenant(fmt.Sprintf("spiffe://lab.test/device/%032x", i), tenant, "default", fmt.Sprintf("LAPTOP-%05d", i), time.Now().UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < rules; i++ {
		body := fmt.Sprintf(`{"plane":"east_west","direction":"outbound","priority":%d,"name":"rule %05d","source":["ep-%d"],"destination":["ep-%d"],"action":{"access":"allow"},"status":"active"}`, 100+i, i, i+1, (i+7)%servers+1)
		if got := askAdmin(cp.handler, token, http.MethodPost, "/admin/rules", body); got.Code != 200 && got.Code != 201 {
			t.Fatalf("rule: %d %s", got.Code, got.Body.String())
		}
	}
	return cp
}

func (cp controlPlaneWithRegistrations) registerServer(t *testing.T, i int) {
	t.Helper()
	body := fmt.Sprintf(`{"alias":"srv-%05d.corp.example.com","kind":"network","source":"manual","address":"10.%d.%d.%d"}`, i, i/65536%250, i/256%256, i%256)
	if got := askAdmin(cp.handler, cp.token, http.MethodPost, "/admin/assets/endpoints", body); got.Code != 200 {
		t.Fatalf("server: %d %s", got.Code, got.Body.String())
	}
}

func (cp controlPlaneWithRegistrations) edge() configBundleSource {
	return configBundleSource{tenantID: "operator", url: cp.server.URL, client: cp.server.Client(), token: cp.fleet,
		verifyPubKeyHex: cp.signer.PublicKeyHex(), requireSigned: true}
}

// whatAnEdgeOfAnEarlierReleaseIsSent is the bundle with its sections inside it, as an Edge that does not ask for
// pages receives it.
func (cp controlPlaneWithRegistrations) whatAnEdgeOfAnEarlierReleaseIsSent(t *testing.T) configBundlePayload {
	t.Helper()
	got := askAdmin(cp.handler, cp.fleet, http.MethodGet, "/admin/config-bundle", "")
	if got.Code != 200 {
		t.Fatalf("bundle: %d %s", got.Code, got.Body.String())
	}
	var envelope agentpolicy.Envelope
	if err := json.Unmarshal(got.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	edge := cp.edge()
	signed, err := agentpolicy.VerifyAny(envelope, edge.acceptedVerifyKeys())
	if err != nil {
		t.Fatal(err)
	}
	var payload configBundlePayload
	if err := json.Unmarshal(signed, &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func sameJSON(t *testing.T, what string, a, b any) {
	t.Helper()
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("%s differs: %d bytes fetched in pages, %d bytes carried in the bundle", what, len(ja), len(jb))
	}
}

// Measured 2026-11-18 on three regions: with 102,000 registered servers the bundle passed what an Edge reads, no
// Edge received any change, and an Edge that restarted kept its door shut.
func TestAnEdgeReceivesMoreThanOneAnswerCouldCarry(t *testing.T) {
	cp := controlPlaneRegistering(t, 1500, 800, 300)
	inside := cp.whatAnEdgeOfAnEarlierReleaseIsSent(t)
	if inside.SectionPages != nil || inside.Rules == nil || inside.Enrolled == nil {
		t.Fatalf("an Edge that did not ask for pages was not sent the sections inside the bundle")
	}
	whole, _ := json.Marshal(inside)

	// What an Edge reads of one answer is set below the size of this deployment's configuration.
	previous := configBundleReadLimit
	configBundleReadLimit = int64(len(whole)) / 3
	t.Cleanup(func() { configBundleReadLimit = previous })

	edge := cp.edge()
	payload, err := edge.fetch(context.Background())
	if err != nil {
		t.Fatalf("the bundle could not be read although its sections are fetched beside it: %v", err)
	}
	if payload.SectionPages == nil || payload.Rules != nil || payload.Enrolled != nil {
		t.Fatalf("the bundle carries the sections it should name: %+v", payload.SectionPages)
	}
	held := sectionsHeld{}
	if err := edge.fillSections(context.Background(), &payload, held); err != nil {
		t.Fatal(err)
	}
	sameJSON(t, "the rules and the catalog", payload.Rules, inside.Rules)
	sameJSON(t, "the device ledger", payload.Enrolled, inside.Enrolled)
	if serversIn(payload.Rules.Endpoints) != 1500 || len(payload.Rules.Rules) != 300 || len(payload.Enrolled.Entries) != 800 {
		t.Fatalf("received %d servers, %d rules, %d devices", serversIn(payload.Rules.Endpoints), len(payload.Rules.Rules), len(payload.Enrolled.Entries))
	}
	if cp.sectionFetches.Load() != 2 {
		t.Fatalf("the Edge asked for sections %d times, want once for each of the two", cp.sectionFetches.Load())
	}

	// The next pull, with nothing changed, fetches no section; and the bundle is still whole.
	again, err := edge.fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := edge.fillSections(context.Background(), &again, held); err != nil {
		t.Fatal(err)
	}
	if cp.sectionFetches.Load() != 2 {
		t.Fatalf("an unchanged section was fetched again (%d fetches)", cp.sectionFetches.Load())
	}
	sameJSON(t, "the rules and the catalog on the next pull", again.Rules, inside.Rules)

	// One server is registered: the section it belongs to is fetched again, and the other is not.
	cp.registerServer(t, 9000)
	changed, err := edge.fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := edge.fillSections(context.Background(), &changed, held); err != nil {
		t.Fatal(err)
	}
	if cp.sectionFetches.Load() != 3 || serversIn(changed.Rules.Endpoints) != 1501 {
		t.Fatalf("after one registration: %d fetches, %d servers", cp.sectionFetches.Load(), serversIn(changed.Rules.Endpoints))
	}
	sameJSON(t, "the rules and the catalog after a registration", changed.Rules, cp.whatAnEdgeOfAnEarlierReleaseIsSent(t).Rules)

	// And an Edge of an earlier release, on the same deployment, is told its trouble by its size.
	earlier := edge
	earlier.url = cp.server.URL
	if got := askAdmin(cp.handler, cp.fleet, http.MethodGet, "/admin/config-bundle", ""); int64(got.Body.Len()) <= configBundleReadLimit {
		t.Fatalf("the bundle with its sections inside is %d bytes, not over the %d this test set", got.Body.Len(), configBundleReadLimit)
	}
}

// A control plane that does not sign cannot have its pages verified, so it names no sections; and an Edge is
// never handed a bundle that names sections without a signature on it.
func TestSectionsAreNamedOnlyBySignedBundles(t *testing.T) {
	cp := controlPlaneRegistering(t, 20, 5, 2)
	payload, err := cp.edge().fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	unsigned := payload
	unsigned.signatureVerified = false
	if err := cp.edge().fillSections(context.Background(), &unsigned, sectionsHeld{}); err == nil {
		t.Fatal("sections named by a bundle that was not verified were fetched")
	}
	unknown := payload
	unknown.SectionPages = &configSectionReference{Protocol: sectionPageProtocol, Epoch: payload.SectionPages.Epoch, Sections: map[string]uint64{"something-new": 1}}
	if err := cp.edge().fillSections(context.Background(), &unknown, sectionsHeld{}); err == nil {
		t.Fatal("a section this release does not know was ignored instead of refused")
	}
	// A request for a version later than the control plane holds is refused: the section must not predate
	// the bundle that named it.
	if _, err := cp.edge().fetchSectionPages(context.Background(), payload.SectionPages.Epoch, sectionAuthored, payload.SectionPages.Sections[sectionAuthored]+100); err == nil {
		t.Fatal("a section older than the bundle that names it was accepted")
	}
	if _, err := cp.edge().fetchSectionPages(context.Background(), "another-epoch", sectionAuthored, 0); err == nil {
		t.Fatal("a section of another control-plane epoch was accepted")
	}
}

func TestASectionStreamThatIsNotWholeIsNotUsed(t *testing.T) {
	signer := testAgentPolicySigner(t)
	row := func(kind, record string) configSectionRow {
		return configSectionRow{Kind: kind, Record: json.RawMessage(record)}
	}
	page := configSectionPage{Protocol: sectionPageProtocol, Epoch: "epoch", Section: sectionAuthored, Generation: 8,
		Offset: 0, NextOffset: 1, Total: 2, Rows: []configSectionRow{row(sectionRowEndpoint, `{"id":"ep-1"}`)}}
	encode := func(p configSectionPage) []byte {
		t.Helper()
		e, err := signer.Sign(p, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(e)
		return append(b, '\n')
	}
	first := encode(page)
	second := page
	second.Offset, second.NextOffset = 1, 2
	second.Rows = []configSectionRow{row(sectionRowEndpoint, `{"id":"ep-2"}`)}
	mixed := second
	mixed.Generation++
	reordered := second
	reordered.Offset = 0
	old := page
	old.Generation = 6
	later := page
	later.Generation, later.NextOffset, later.Total = 9, 1, 1
	other := second
	other.Section = sectionEnrolled
	unknown := second
	unknown.Rows = []configSectionRow{row("something-new", `{}`)}
	wrongKind := second
	wrongKind.Rows = []configSectionRow{row(sectionRowEntry, `{}`)}
	forged := append([]byte{}, encode(second)...)
	forged = []byte(strings.Replace(string(forged), `"payload_b64":"`, `"payload_b64":"e30`, 1))
	join := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	cases := map[string][]byte{
		"empty": nil, "cut short": first, "two versions": join(first, encode(mixed)), "out of order": join(first, encode(reordered)),
		"older than the bundle": encode(old), "later than the bundle named": encode(later), "another section's page": join(first, encode(other)), "a kind not known": join(first, encode(unknown)),
		"a row of the other section": join(first, encode(wrongKind)), "a page not signed by the control plane": join(first, forged),
		"trailing pages": join(first, encode(second), encode(second)), "one page too large": []byte(strings.Repeat("x", sectionPageBodyBytes+1)),
	}
	for name, body := range cases {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
		source := configBundleSource{url: server.URL, client: server.Client(), verifyPubKeyHex: signer.PublicKeyHex()}
		if got, err := source.fetchSectionPages(context.Background(), "epoch", sectionAuthored, 8); err == nil || got != nil {
			t.Errorf("%s: a section that is not whole, or not the one named, was accepted", name)
		}
		server.Close()
	}
	// The same two pages, whole, are accepted.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(join(first, encode(second))) }))
	defer server.Close()
	source := configBundleSource{url: server.URL, client: server.Client(), verifyPubKeyHex: signer.PublicKeyHex()}
	if got, err := source.fetchSectionPages(context.Background(), "epoch", sectionAuthored, 8); err != nil || got == nil || len(got.authored().Endpoints) != 2 || got.generation != 8 {
		t.Fatalf("a whole section was refused: %v", err)
	}
}

// A page is bounded so that one decode is; how many pages there are is not.
func TestAPageIsBoundedAndTheSectionIsNot(t *testing.T) {
	rows := make([]configSectionRow, 0, 20000)
	for i := 0; i < 20000; i++ {
		rows = append(rows, configSectionRow{Kind: sectionRowEndpoint, Record: json.RawMessage(fmt.Sprintf(`{"id":"ep-%d","tenant_id":"tenant_x","alias":"srv-%05d.corp.example.com","kind":"network","address":"10.0.0.1","source":"manual"}`, i, i))})
	}
	pages, offset := 0, 0
	for {
		page, err := makeConfigSectionPage(rows, sectionAuthored, "epoch", 1, offset)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(page)
		if len(body)*4/3+512 > sectionPageBodyBytes {
			t.Fatalf("a page of %d bytes does not fit the response bound once signed", len(body))
		}
		pages++
		if page.NextOffset == page.Total {
			break
		}
		if page.NextOffset == offset {
			t.Fatal("a page made no progress")
		}
		offset = page.NextOffset
	}
	if pages < 5 {
		t.Fatalf("20,000 records fit %d pages; the test proves nothing about more than one", pages)
	}
	if _, err := makeConfigSectionPage([]configSectionRow{{Kind: sectionRowEndpoint, Record: json.RawMessage(`"` + strings.Repeat("x", sectionPageRowsBytes) + `"`)}}, sectionAuthored, "epoch", 1, 0); err == nil {
		t.Fatal("a record larger than a page was accepted")
	}
}

// The control plane knows the size of what it sends, and to whom.
func TestTheControlPlaneSaysWhenAnEarlierEdgeCannotReadItsConfiguration(t *testing.T) {
	previous, every := configBundleReadLimit, bundleSizeSaidEvery
	configBundleReadLimit, bundleSizeSaidEvery = 1000, time.Minute
	t.Cleanup(func() { configBundleReadLimit, bundleSizeSaidEvery = previous, every; bundleSizeLastSaid.Store(0) })
	now := time.Now()
	bundleSizeLastSaid.Store(0)
	if said := noteABundleAnEarlierEdgeCannotRead(700, "10.0.0.1", now); said != "" {
		t.Fatalf("a bundle well inside what an Edge reads was remarked on: %s", said)
	}
	if said := noteABundleAnEarlierEdgeCannotRead(850, "10.0.0.1", now); !strings.Contains(said, "nearly_too_large") {
		t.Fatalf("a bundle near what an Edge reads: %q", said)
	}
	if said := noteABundleAnEarlierEdgeCannotRead(5000, "10.0.0.1", now.Add(time.Second)); said != "" {
		t.Fatal("said twice within the minute")
	}
	if said := noteABundleAnEarlierEdgeCannotRead(5000, "10.0.0.2", now.Add(2*time.Minute)); !strings.Contains(said, "too_large_for_this_edge") || !strings.Contains(said, "10.0.0.2") || !strings.Contains(said, "NONE") {
		t.Fatalf("a bundle past what an Edge reads: %q", said)
	}
}
