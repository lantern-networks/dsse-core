package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
)

// sectionBytes counts what the control plane sent in answers for sections.
type countingWriter struct {
	http.ResponseWriter
	n *atomic.Int64
}

func (w countingWriter) Write(b []byte) (int, error) {
	w.n.Add(int64(len(b)))
	return w.ResponseWriter.Write(b)
}
func (w countingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (cp controlPlaneWithRegistrations) countingSectionBytes(t *testing.T) (configBundleSource, *atomic.Int64) {
	t.Helper()
	sent := &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/config-section-page" {
			cp.handler.ServeHTTP(countingWriter{w, sent}, r)
			return
		}
		cp.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	edge := cp.edge()
	edge.url, edge.client = server.URL, server.Client()
	return edge, sent
}

func pullWhole(t *testing.T, edge configBundleSource, held sectionsHeld) configBundlePayload {
	t.Helper()
	payload, err := edge.fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := edge.fillSections(context.Background(), &payload, held); err != nil {
		t.Fatal(err)
	}
	return payload
}

// Measured 2026-11-18 on three regions with 102,000 servers, 50,000 devices and 10,000 rules: one server was
// registered, and each Edge fetched the whole 28.7 MiB section to learn of it.
func TestOneRegistrationSendsAnEdgeOneRegistration(t *testing.T) {
	cp := controlPlaneRegistering(t, 3000, 1000, 200)
	edge, sent := cp.countingSectionBytes(t)
	held := sectionsHeld{}
	pullWhole(t, edge, held)
	whole := sent.Load()
	if whole < 500_000 {
		t.Fatalf("the sections are %d bytes; the test proves nothing about a large one", whole)
	}

	sent.Store(0)
	cp.registerServer(t, 9000)
	payload := pullWhole(t, edge, held)
	changed := sent.Load()
	if changed == 0 || changed > 4096 {
		t.Fatalf("after one registration the Edge was sent %d bytes of sections; the whole is %d", changed, whole)
	}
	sameJSON(t, "what the Edge holds after being sent the change", payload.Rules, cp.whatAnEdgeOfAnEarlierReleaseIsSent(t).Rules)
	if serversIn(payload.Rules.Endpoints) != 3001 {
		t.Fatalf("the Edge holds %d servers, want 3001", serversIn(payload.Rules.Endpoints))
	}

	// A device is disabled: the ledger's section is sent as one entry, and the other section not at all.
	sent.Store(0)
	if _, ok := cp.ledger.SetEnabled(fmt.Sprintf("spiffe://lab.test/device/%032x", 7), false, time.Now().UTC().Format(time.RFC3339)); !ok {
		t.Fatal("the device was not found")
	}
	payload = pullWhole(t, edge, held)
	if got := sent.Load(); got == 0 || got > 4096 {
		t.Fatalf("after one device was disabled the Edge was sent %d bytes of sections", got)
	}
	sameJSON(t, "the device ledger after one device was disabled", payload.Enrolled, cp.whatAnEdgeOfAnEarlierReleaseIsSent(t).Enrolled)
}

// The same administrator's changes reach an Edge that is sent what changed, an Edge that starts and fetches
// everything, and an Edge of an earlier release that is sent the sections inside the bundle. After every change
// all three hold the same lists, record for record.
func TestAnEdgeSentChangesHoldsWhatAnEdgeSentEverythingHolds(t *testing.T) {
	cp := controlPlaneRegistering(t, 60, 30, 12)
	edge := cp.edge()
	following := sectionsHeld{}
	pullWhole(t, edge, following)
	r := rand.New(rand.NewSource(11))
	servers, rules := []string{}, []string{}
	list := func(path string) []map[string]any {
		got := askAdmin(cp.handler, cp.token, http.MethodGet, path, "")
		var rows []map[string]any
		_ = json.Unmarshal(got.Body.Bytes(), &rows)
		return rows
	}
	now := func() string { return time.Now().UTC().Format(time.RFC3339) }
	for step := 0; step < 120; step++ {
		switch pick := r.Intn(10); {
		case pick <= 2:
			body := fmt.Sprintf(`{"alias":"added-%04d","kind":"network","source":"manual","address":"10.200.%d.%d"}`, step, step/250, step%250+1)
			got := askAdmin(cp.handler, cp.token, http.MethodPost, "/admin/assets/endpoints", body)
			var e struct{ ID string }
			_ = json.Unmarshal(got.Body.Bytes(), &e)
			servers = append(servers, e.ID)
		case pick == 3 && len(servers) > 0:
			i := r.Intn(len(servers))
			if got := askAdmin(cp.handler, cp.token, http.MethodDelete, "/admin/assets/endpoints/"+servers[i], ""); got.Code != 200 && got.Code != 404 {
				t.Fatalf("step %d: removing a server answered %d", step, got.Code)
			}
			servers = append(servers[:i], servers[i+1:]...)
		case pick == 4 && len(servers) > 0:
			body := fmt.Sprintf(`{"id":%q,"alias":"renamed-%04d","kind":"network","source":"manual","address":"10.201.0.%d"}`, servers[r.Intn(len(servers))], step, step%250+1)
			_ = askAdmin(cp.handler, cp.token, http.MethodPost, "/admin/assets/endpoints", body)
		case pick == 5:
			body := fmt.Sprintf(`{"plane":"east_west","direction":"outbound","priority":%d,"name":"added %04d","source":["ep-1"],"destination":["ep-2"],"action":{"access":"allow"},"status":"active"}`, 3000+r.Intn(5), step)
			got := askAdmin(cp.handler, cp.token, http.MethodPost, "/admin/rules", body)
			var rule struct{ ID string }
			_ = json.Unmarshal(got.Body.Bytes(), &rule)
			if rule.ID != "" {
				rules = append(rules, rule.ID)
			}
		case pick == 6 && len(rules) > 0:
			i := r.Intn(len(rules))
			_ = askAdmin(cp.handler, cp.token, http.MethodDelete, "/admin/rules/"+rules[i], "")
			rules = append(rules[:i], rules[i+1:]...)
		case pick == 7:
			if _, err := cp.ledger.EnrollDeviceForTenant(fmt.Sprintf("spiffe://lab.test/device/added-%04d", step), "operator", "default", "ADDED", now()); err != nil {
				t.Fatal(err)
			}
		case pick == 8:
			_, _ = cp.ledger.SetEnabled(fmt.Sprintf("spiffe://lab.test/device/%032x", r.Intn(30)), r.Intn(2) == 0, now())
		default:
			// Two changes between two pulls.
			_ = askAdmin(cp.handler, cp.token, http.MethodPost, "/admin/assets/endpoints", fmt.Sprintf(`{"alias":"pair-%04d-a","kind":"network","source":"manual","address":"10.202.0.1"}`, step))
			_ = askAdmin(cp.handler, cp.token, http.MethodPost, "/admin/assets/endpoints", fmt.Sprintf(`{"alias":"pair-%04d-b","kind":"network","source":"manual","address":"10.202.0.2"}`, step))
		}
		_ = list
		sentChanges := pullWhole(t, edge, following)
		sentEverything := pullWhole(t, edge, sectionsHeld{})
		inside := cp.whatAnEdgeOfAnEarlierReleaseIsSent(t)
		sameJSON(t, fmt.Sprintf("step %d: the rules and the catalog, sent as changes and sent whole", step), sentChanges.Rules, sentEverything.Rules)
		sameJSON(t, fmt.Sprintf("step %d: the rules and the catalog, sent as changes and carried in the bundle", step), sentChanges.Rules, inside.Rules)
		sameJSON(t, fmt.Sprintf("step %d: the device ledger, sent as changes and sent whole", step), sentChanges.Enrolled, sentEverything.Enrolled)
		sameJSON(t, fmt.Sprintf("step %d: the device ledger, sent as changes and carried in the bundle", step), sentChanges.Enrolled, inside.Enrolled)
	}
}

// What the control plane remembers of its own answers is not a store. When it does not reach back to the version
// an Edge holds — a control plane that restarted, removals forgotten — the Edge is sent the whole section, and
// holds the same thing.
func TestAnEdgeTheControlPlaneCannotAnswerWithChangesIsSentEverything(t *testing.T) {
	previous := sectionRemovalsRemembered
	sectionRemovalsRemembered = 3
	t.Cleanup(func() { sectionRemovalsRemembered = previous })
	cp := controlPlaneRegistering(t, 40, 5, 2)
	edge, sent := cp.countingSectionBytes(t)
	behind := sectionsHeld{}
	pullWhole(t, edge, behind)
	whole := sent.Load()

	// More servers are removed than are remembered, while the Edge is away.
	for i := 1; i <= 8; i++ {
		if got := askAdmin(cp.handler, cp.token, http.MethodDelete, fmt.Sprintf("/admin/assets/endpoints/ep-%d", i), ""); got.Code != 200 {
			t.Fatalf("removing ep-%d answered %d %s", i, got.Code, got.Body.String())
		}
		// Somebody else pulls after each, so each removal is a version the control plane read.
		pullWhole(t, edge, sectionsHeld{})
	}
	sent.Store(0)
	payload := pullWhole(t, edge, behind)
	if got := sent.Load(); got < whole/2 {
		t.Fatalf("an Edge behind what the control plane remembers was sent %d bytes; the whole is about %d", got, whole)
	}
	sameJSON(t, "what an Edge that was behind holds", payload.Rules, cp.whatAnEdgeOfAnEarlierReleaseIsSent(t).Rules)
	if serversIn(payload.Rules.Endpoints) != 32 {
		t.Fatalf("it holds %d servers, want 32", serversIn(payload.Rules.Endpoints))
	}

	// An Edge holding a section of another epoch says nothing of what it holds, and is sent everything.
	other := sectionsHeld{sectionAuthored: {section: sectionAuthored, epoch: "an-earlier-control-plane", generation: 999999}}
	sent.Store(0)
	payload = pullWhole(t, edge, other)
	if got := sent.Load(); got < whole/2 || serversIn(payload.Rules.Endpoints) != 32 {
		t.Fatalf("an Edge holding another control plane's section was sent %d bytes and holds %d servers", got, serversIn(payload.Rules.Endpoints))
	}
}

func TestChangesFromAVersionAnEdgeDoesNotHoldAreNotUsed(t *testing.T) {
	signer := testAgentPolicySigner(t)
	encode := func(p configSectionPage) []byte {
		e, err := signer.Sign(p, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(e)
		return append(b, '\n')
	}
	row := func(id string) configSectionRow {
		return configSectionRow{Kind: sectionRowEndpoint, Key: "tenant_x\x00" + id, Record: json.RawMessage(`{"id":"` + id + `","tenant_id":"tenant_x"}`)}
	}
	changes := configSectionPage{Protocol: sectionPageProtocol, Epoch: "epoch", Section: sectionAuthored, Generation: 9, Since: 8,
		Offset: 0, NextOffset: 2, Total: 2, Rows: []configSectionRow{row("ep-3"), {Kind: sectionRowEndpoint, Key: "tenant_x\x00ep-1", Deleted: true}}}
	holding := func(generation uint64) *fetchedSection {
		f := &fetchedSection{section: sectionAuthored, epoch: "epoch", generation: generation}
		for _, id := range []string{"ep-1", "ep-2"} {
			put, err := sectionRowPut(sectionAuthored, row(id), false)
			if err != nil {
				t.Fatal(err)
			}
			put(f)
		}
		return f
	}
	serve := func(body []byte) (configBundleSource, func()) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
		return configBundleSource{url: server.URL, client: server.Client(), verifyPubKeyHex: signer.PublicKeyHex()}, server.Close
	}

	// Held at the version the changes were made from: they are applied.
	source, done := serve(encode(changes))
	held := holding(8)
	got, err := source.fetchSectionPages(context.Background(), "epoch", sectionAuthored, 9, held)
	done()
	if err != nil || got != held || got.generation != 9 || len(got.authored().Endpoints) != 2 || got.authored().Endpoints[0].ID != "ep-2" || got.authored().Endpoints[1].ID != "ep-3" {
		t.Fatalf("changes from the version held were not applied: %v", err)
	}

	refused := map[string]struct {
		page configSectionPage
		held *fetchedSection
	}{
		"changes from another version":         {changes, holding(7)},
		"changes sent to an Edge holding none": {changes, nil},
	}
	wholeNamingARemoval := changes
	wholeNamingARemoval.Since = 0
	refused["a whole section that names a record as removed"] = struct {
		page configSectionPage
		held *fetchedSection
	}{wholeNamingARemoval, holding(8)}
	misnamed := changes
	misnamed.Rows = []configSectionRow{{Kind: sectionRowEndpoint, Key: "tenant_x\x00ep-9", Record: json.RawMessage(`{"id":"ep-3","tenant_id":"tenant_x"}`)}, changes.Rows[1]}
	refused["a record named as one and saying it is another"] = struct {
		page configSectionPage
		held *fetchedSection
	}{misnamed, holding(8)}
	for name, c := range refused {
		source, done := serve(encode(c.page))
		before := ""
		if c.held != nil {
			b, _ := json.Marshal(c.held.authored())
			before = string(b)
		}
		got, err := source.fetchSectionPages(context.Background(), "epoch", sectionAuthored, 9, c.held)
		done()
		if err == nil || got != nil {
			t.Errorf("%s: accepted", name)
		}
		if c.held != nil {
			after, _ := json.Marshal(c.held.authored())
			if string(after) != before || c.held.generation != func() uint64 {
				if strings.Contains(name, "another version") {
					return 7
				}
				return 8
			}() {
				t.Errorf("%s: what the Edge held was changed by an answer it refused", name)
			}
		}
	}
	_ = agentpolicy.Envelope{}
}
