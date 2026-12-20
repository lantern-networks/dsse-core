package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func (cp controlPlaneWithRegistrations) enrol(t *testing.T, i int) {
	t.Helper()
	if _, err := cp.ledger.EnrollDeviceForTenant(fmt.Sprintf("spiffe://lab.test/device/later-%04d", i), "operator", "default", "LATER", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
}

// Found in the fifth review. Servers and devices went (2,1) -> (3,1) -> (3,2) -> (4,2) on the control plane. An
// Edge that took a bundle in the middle was handed the servers of a later moment and kept the devices of an
// earlier one: (4,1), every page signed, a configuration the deployment never had.
func TestAnEdgeNeverHoldsAConfigurationTheDeploymentNeverHad(t *testing.T) {
	cp := controlPlaneRegistering(t, 2, 1, 0)
	edge := cp.edge()
	held := sectionsHeld{}
	pullWhole(t, edge, held)

	cp.registerServer(t, 100) // (3,1)
	bundle, err := edge.fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The deployment moves on before the Edge has fetched what the bundle names.
	cp.enrol(t, 1)            // (3,2)
	cp.registerServer(t, 101) // (4,2)
	// Another Edge pulls, so the control plane has read the later moment too.
	pullWhole(t, cp.edge(), sectionsHeld{})

	if err := edge.fillSections(context.Background(), &bundle, held); err != nil {
		t.Fatalf("the sections of the bundle the Edge took could not be fetched while still kept: %v", err)
	}
	servers, devices := serversIn(bundle.Rules.Endpoints), len(bundle.Enrolled.Entries)
	if servers != 3 || devices != 1 {
		t.Fatalf("the Edge holds %d servers and %d devices; the bundle it took was of the moment with 3 and 1", servers, devices)
	}

	// The next pull brings it to the present, whole and together.
	now := pullWhole(t, edge, held)
	if serversIn(now.Rules.Endpoints) != 4 || len(now.Enrolled.Entries) != 2 {
		t.Fatalf("after the next pull the Edge holds %d servers and %d devices, want 4 and 2", serversIn(now.Rules.Endpoints), len(now.Enrolled.Entries))
	}
}

// A bundle whose sections are no longer kept is not served something else in their place: the Edge is told, and
// fetches the bundle again.
func TestASectionNoLongerKeptAtTheVersionNamedIsNotReplacedByAnother(t *testing.T) {
	previous := sectionReadingsKept
	sectionReadingsKept = 2
	t.Cleanup(func() { sectionReadingsKept = previous })
	cp := controlPlaneRegistering(t, 2, 1, 0)
	edge := cp.edge()
	old, err := edge.fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		cp.registerServer(t, 200+i)
		pullWhole(t, cp.edge(), sectionsHeld{})
	}
	err = edge.fillSections(context.Background(), &old, sectionsHeld{})
	if !errors.Is(err, errSectionNoLongerHeld) {
		t.Fatalf("a bundle whose sections are no longer kept was answered: %v", err)
	}
	if old.Rules != nil || old.Enrolled != nil {
		t.Fatal("the bundle was filled with sections of another moment")
	}
}

func rowsForHistory(names map[string]string) []configSectionRow {
	rows := []configSectionRow{}
	for _, id := range []string{"ep-1", "ep-2", "ep-3"} {
		if name, ok := names[id]; ok {
			rows = append(rows, configSectionRow{Kind: sectionRowEndpoint, Key: "t\x00" + id, Record: json.RawMessage(`{"id":"` + id + `","alias":"` + name + `"}`)})
		}
	}
	return rows
}

// Found in the fifth review. Version 1 was read twice at once; the reading that finished after version 2 had been
// served became the one the next was compared with. A name changed in 2 and changed back in 3, and an Edge
// holding 2 was told nothing had changed up to 3.
func TestAReadingThatFinishesLateDoesNotRewriteWhatWasServed(t *testing.T) {
	c := newSectionChanges()
	c.note(sectionAuthored, 1, rowsForHistory(map[string]string{"ep-1": "db", "ep-2": "web"}))
	two := c.note(sectionAuthored, 2, rowsForHistory(map[string]string{"ep-1": "database", "ep-2": "web"}))
	late := c.note(sectionAuthored, 0, rowsForHistory(map[string]string{"ep-1": "db", "ep-2": "web"})) // an older reading arrives now
	if late.answersChanges {
		t.Fatal("a reading older than the latest claims a place in the history")
	}
	if _, ok := c.after(late, 0); ok {
		t.Fatal("a reading older than the latest was offered as changes")
	}
	three := c.note(sectionAuthored, 3, rowsForHistory(map[string]string{"ep-1": "db", "ep-2": "web"}))
	changes, ok := c.after(three, 2)
	if !ok || len(changes) != 1 || changes[0].Key != "t\x00ep-1" || !strings.Contains(string(changes[0].Record), `"db"`) {
		t.Fatalf("an Edge holding version 2 was told %d changes up to 3 (ok=%v); the name changed back", len(changes), ok)
	}
	// The same version read again is the same reading, not a new history.
	if c.note(sectionAuthored, 2, rowsForHistory(map[string]string{"ep-1": "something else"})) != two {
		t.Fatal("a version already read was read again as something else")
	}
}

// Found in the review of 2026-11-19. Readings finished 1, 3, 2: version 3 was compared with 1. An Edge took 2
// whole and asked for 3; a name that changed in 2 and changed back in 3 is the same in 1 and 3, and it was told
// nothing had changed. It must be sent the whole of 3.
func TestAnEdgeHoldingALateReadingIsSentTheWholeOfTheNext(t *testing.T) {
	c := newSectionChanges()
	c.note(sectionAuthored, 1, rowsForHistory(map[string]string{"ep-1": "db", "ep-2": "web"}))
	three := c.note(sectionAuthored, 3, rowsForHistory(map[string]string{"ep-1": "db", "ep-2": "web"}))
	two := c.note(sectionAuthored, 2, rowsForHistory(map[string]string{"ep-1": "database", "ep-2": "web"}))
	if c.find(sectionAuthored, 2) != two {
		t.Fatal("the late reading is not kept to be served whole")
	}
	if changes, ok := c.after(three, 2); ok {
		t.Fatalf("an Edge holding the late version 2 was answered with %d changes up to 3; it must be sent the whole section", len(changes))
	}
	// An Edge holding 1, which the history did compare through, is still answered with changes.
	if changes, ok := c.after(three, 1); !ok || len(changes) != 0 {
		t.Fatalf("an Edge holding version 1 was answered ok=%v with %d changes", ok, len(changes))
	}
	// And the next reading still refuses to answer from 2.
	four := c.note(sectionAuthored, 4, rowsForHistory(map[string]string{"ep-1": "db", "ep-2": "www"}))
	if _, ok := c.after(four, 2); ok {
		t.Fatal("version 4 answered changes from the late version 2")
	}
	if changes, ok := c.after(four, 3); !ok || len(changes) != 1 {
		t.Fatalf("an Edge holding 3 was answered ok=%v with %d changes up to 4", ok, len(changes))
	}
}

// Found in the re-review of 2026-11-19: after readings 1, 3, 2, a later version's history moved past its removals
// and the one note of the late 2 went with it; version 3, still served, answered an Edge holding 2 with
// "nothing changed" again. And notes of late versions piled up while no removals moved the history on.
func TestALateVersionStaysOffTheHistoryOfEverySnapshotStillServed(t *testing.T) {
	removals, late := sectionRemovalsRemembered, sectionLateRemembered
	sectionRemovalsRemembered, sectionLateRemembered = 1, 3
	t.Cleanup(func() { sectionRemovalsRemembered, sectionLateRemembered = removals, late })
	c := newSectionChanges()
	c.note(sectionAuthored, 1, rowsForHistory(map[string]string{"ep-1": "db", "ep-2": "web", "ep-3": "x", "ep-4": "y"}))
	three := c.note(sectionAuthored, 3, rowsForHistory(map[string]string{"ep-1": "db", "ep-2": "web", "ep-3": "x", "ep-4": "y"}))
	c.note(sectionAuthored, 2, rowsForHistory(map[string]string{"ep-1": "database", "ep-2": "web", "ep-3": "x", "ep-4": "y"}))
	// Version 4 removes more than is remembered: its history starts again.
	c.note(sectionAuthored, 4, rowsForHistory(map[string]string{"ep-1": "db"}))
	if c.find(sectionAuthored, 3) != three {
		t.Fatal("the premise: version 3 is still served")
	}
	if changes, ok := c.after(three, 2); ok {
		t.Fatalf("version 3 answered an Edge holding the late 2 with %d changes", len(changes))
	}
	// Many late readings: each snapshot remembers a bounded number, and one it forgets is never answered from.
	c = newSectionChanges()
	rows := rowsForHistory(map[string]string{"ep-1": "db"})
	c.note(sectionAuthored, 100, rows)
	for v := uint64(1); v <= 20; v++ {
		c.note(sectionAuthored, 100+2*v, rows)
		c.note(sectionAuthored, 100+2*v-1, rows) // finishes after the later one
	}
	latest := c.find(sectionAuthored, 140)
	if latest == nil || len(latest.late) > sectionLateRemembered {
		t.Fatalf("the latest snapshot remembers %d late versions", len(latest.late))
	}
	for v := uint64(101); v < 140; v += 2 {
		if _, ok := c.after(latest, v); ok {
			t.Fatalf("an Edge holding the late version %d was answered with changes", v)
		}
	}
	if _, ok := c.after(latest, 138); !ok {
		t.Fatal("an Edge holding a version on the history was not answered with changes")
	}
}

// Found in the third review of 2026-11-19: late readings pushed the latest version out of the readings kept to
// be served. Version 6, read after that, differs in one name; version 9 has the name back. An Edge holding 6
// asked for 9 and was told nothing had changed.
func TestALateVersionIsNotedOnTheLatestWhenItIsNoLongerKeptToBeServed(t *testing.T) {
	c := newSectionChanges()
	same := map[string]string{"ep-1": "db", "ep-2": "web"}
	c.note(sectionAuthored, 1, rowsForHistory(same))
	c.note(sectionAuthored, 8, rowsForHistory(same))
	for _, late := range []uint64{2, 3, 4, 5} { // enough to push 8 out of the readings kept
		c.note(sectionAuthored, late, rowsForHistory(same))
	}
	if c.find(sectionAuthored, 8) != nil {
		t.Fatalf("the premise: version 8 is no longer kept to be served (%d readings are)", sectionReadingsKept)
	}
	six := c.note(sectionAuthored, 6, rowsForHistory(map[string]string{"ep-1": "database", "ep-2": "web"}))
	if c.find(sectionAuthored, 6) != six {
		t.Fatal("the premise: version 6 is served whole")
	}
	nine := c.note(sectionAuthored, 9, rowsForHistory(same))
	if changes, ok := c.after(nine, 6); ok {
		t.Fatalf("an Edge holding the late version 6 was answered with %d changes up to 9; the name changed back", len(changes))
	}
	if _, ok := c.after(nine, 8); !ok {
		t.Fatal("an Edge holding version 8, which the history compared through, was not answered with changes")
	}
}

// Found in the fifth review: "the newest ten thousand" kept all fourteen thousand of a removal made in one
// version, for good.
func TestRemovalsPastWhatIsRememberedAreForgottenTogether(t *testing.T) {
	previous := sectionRemovalsRemembered
	sectionRemovalsRemembered = 10
	t.Cleanup(func() { sectionRemovalsRemembered = previous })
	many := map[string]string{}
	rows := []configSectionRow{}
	for i := 0; i < 14; i++ {
		id := fmt.Sprintf("ep-%02d", i)
		many[id] = "x"
		rows = append(rows, configSectionRow{Kind: sectionRowEndpoint, Key: "t\x00" + id, Record: json.RawMessage(`{"id":"` + id + `"}`)})
	}
	c := newSectionChanges()
	c.note(sectionAuthored, 1, rows)
	two := c.note(sectionAuthored, 2, []configSectionRow{}) // all fourteen removed in one version
	if len(two.removed) != 0 || two.since != 2 {
		t.Fatalf("%d removals are kept after passing what is remembered; changes are answered from version %d", len(two.removed), two.since)
	}
	if _, ok := c.after(two, 1); ok {
		t.Fatal("an Edge holding the version before the removals was offered changes; it has to be sent everything")
	}
	three := c.note(sectionAuthored, 3, rows[:1])
	if changes, ok := c.after(three, 2); !ok || len(changes) != 1 || len(three.removed) != 0 {
		t.Fatalf("after the removals were forgotten, an Edge holding version 2 was told %d changes (ok=%v), %d removals kept", len(changes), ok, len(three.removed))
	}
}

// Found in the fifth review. The administration API stores a group of up to 1 MiB; a static group of 25,000
// devices is 264 KB; a page holds 240 KiB. That one group stopped the configuration of every organization, and
// the test of it passed because it checked that such a record was refused.
func TestAGroupLargerThanAPageReachesAnEdgeAsItWasStored(t *testing.T) {
	cp := controlPlaneRegistering(t, 3, 1, 0)
	members := make([]string, 0, 25000)
	for i := 0; i < 25000; i++ {
		members = append(members, fmt.Sprintf("enrolled-%020d", i))
	}
	body, _ := json.Marshal(map[string]any{"alias": "every laptop", "static_members": members})
	if len(body) < sectionPageRowsBytes {
		t.Fatalf("the group is %d bytes, not larger than a page", len(body))
	}
	if got := askAdmin(cp.handler, cp.token, http.MethodPost, "/admin/assets/groups", string(body)); got.Code != 200 {
		t.Fatalf("storing the group answered %d %s", got.Code, got.Body.String()[:200])
	}
	edge := cp.edge()
	held := sectionsHeld{}
	payload := pullWhole(t, edge, held)
	inside := cp.whatAnEdgeOfAnEarlierReleaseIsSent(t)
	sameJSON(t, "the rules and the catalog with a group larger than a page", payload.Rules, inside.Rules)
	if len(payload.Rules.Groups) != 1 || len(payload.Rules.Groups[0].StaticMembers) != 25000 {
		t.Fatalf("the Edge holds %d groups", len(payload.Rules.Groups))
	}
	// And as a change: one more server, then the group itself changed.
	cp.registerServer(t, 300)
	members = append(members, "enrolled-one-more")
	body, _ = json.Marshal(map[string]any{"id": payload.Rules.Groups[0].ID, "alias": "every laptop", "static_members": members})
	if got := askAdmin(cp.handler, cp.token, http.MethodPost, "/admin/assets/groups", string(body)); got.Code != 200 {
		t.Fatalf("changing the group answered %d", got.Code)
	}
	payload = pullWhole(t, edge, held)
	sameJSON(t, "the rules and the catalog after the large group changed", payload.Rules, cp.whatAnEdgeOfAnEarlierReleaseIsSent(t).Rules)
	if len(payload.Rules.Groups[0].StaticMembers) != 25001 {
		t.Fatalf("the Edge holds a group of %d members", len(payload.Rules.Groups[0].StaticMembers))
	}
}

func TestPiecesThatDoNotMakeOneRecordAreRefused(t *testing.T) {
	record := []byte(`{"id":"` + strings.Repeat("x", 3*sectionRowPieceBytes) + `"}`)
	whole := []configSectionRow{{Kind: sectionRowGroup, Key: "t\x00g", Record: record}, {Kind: sectionRowEndpoint, Key: "t\x00e", Record: json.RawMessage(`{"id":"e"}`)}}
	sent := rowsAsSent(whole)
	if len(sent) != 5 {
		t.Fatalf("a record of %d bytes was sent as %d rows", len(record), len(sent)-1)
	}
	back, err := rowsAsHeld(sent)
	if err != nil || len(back) != 2 || string(back[0].Record) != string(record) || string(back[1].Record) != `{"id":"e"}` {
		t.Fatalf("the pieces did not make the record again: %v", err)
	}
	other := strings.Repeat("0", 64)
	altered := append([]byte(nil), sent[1].Piece...)
	altered[0] ^= 0x01
	broken := map[string][]configSectionRow{
		"a piece missing":               append(append([]configSectionRow{}, sent[:2]...), sent[3:]...),
		"pieces out of order":           {sent[1], sent[0], sent[2], sent[3], sent[4]},
		"the last piece cut off":        sent[:3],
		"a piece of another record":     {sent[0], {Kind: sectionRowGroup, Of: other, Part: 2, Parts: 4, Piece: sent[1].Piece}, sent[2], sent[3]},
		"a piece that says it is whole": {sent[0], {Kind: sectionRowGroup, Of: sent[0].Of, Part: 2, Parts: 4, Piece: sent[1].Piece, Record: json.RawMessage(`{}`)}, sent[2], sent[3]},
		"a piece that was altered":      {sent[0], {Kind: sectionRowGroup, Of: sent[0].Of, Part: 2, Parts: 4, Piece: altered}, sent[2], sent[3], sent[4]},
		"a piece that names a key":      {sent[0], {Kind: sectionRowGroup, Key: "t\x00g", Of: sent[0].Of, Part: 2, Parts: 4, Piece: sent[1].Piece}, sent[2], sent[3], sent[4]},
	}
	for name, rows := range broken {
		if got, err := rowsAsHeld(rows); err == nil {
			t.Errorf("%s: accepted as %d rows", name, len(got))
		}
	}
}

// Found in the review of 2026-11-19: a group with a long id of its own fitted the earlier pages, and its pieces
// did not — each repeated the whole id. The id is carried once, inside the pieces, and comes back as it was.
func TestARecordWithALongKeyIsCarriedInPiecesThatFit(t *testing.T) {
	key := "t\x00" + strings.Repeat("k", 200<<10)
	record := json.RawMessage(`{"id":"` + strings.Repeat("k", 200<<10) + `","members":["` + strings.Repeat("m", 30<<10) + `"]}`)
	rows := []configSectionRow{{Kind: sectionRowGroup, Key: key, Record: record}, {Kind: sectionRowGroup, Key: "t\x00gone-with-a-long-id", Deleted: true}}
	sent := rowsAsSent(rows)
	for offset := 0; offset < len(sent); {
		page, err := makeConfigSectionPage(sent, sectionAuthored, "epoch", 1, offset)
		if err != nil {
			t.Fatalf("the rows could not be paged: %v", err)
		}
		if page.NextOffset == offset {
			t.Fatal("a page carried nothing")
		}
		offset = page.NextOffset
	}
	back, err := rowsAsHeld(sent)
	if err != nil || len(back) != 2 || back[0].Key != key || string(back[0].Record) != string(record) || !back[1].Deleted {
		t.Fatalf("the rows did not come back as they were: %v", err)
	}
}

// Found in the fifth review: an entry derived from a device rode to Edges beside the authored ones and moved no
// version, so an Edge already running never received it while one that started later did.
func TestAnEntryDerivedFromADeviceReachesAnEdgeThatIsAlreadyRunning(t *testing.T) {
	cp := controlPlaneRegistering(t, 2, 1, 0)
	running := cp.edge()
	held := sectionsHeld{}
	pullWhole(t, running, held)

	// A device of the organization this node enforces for: those are the ones it derives entries from.
	if _, err := cp.ledger.EnrollDeviceForTenant("spiffe://lab.test/device/derived-0007", testEvaluator().PolicyBundle.TenantID, "default", "DERIVED", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	// Listing the endpoints is what derives the catalog's entries from the ledger on the control plane.
	if got := askAdmin(cp.handler, cp.token, http.MethodGet, "/admin/assets/endpoints", ""); got.Code != 200 {
		t.Fatalf("listing endpoints answered %d %s", got.Code, got.Body.String())
	}
	inside := cp.whatAnEdgeOfAnEarlierReleaseIsSent(t)
	derived := 0
	for _, e := range inside.Rules.Endpoints {
		if e.Source == "enrolled" {
			derived++
		}
	}
	if derived == 0 {
		t.Fatal("no entry was derived from a device; this test would prove nothing")
	}
	alreadyRunning := pullWhole(t, running, held)
	startedNow := pullWhole(t, cp.edge(), sectionsHeld{})
	sameJSON(t, "the catalog on an Edge already running and in the bundle", alreadyRunning.Rules, inside.Rules)
	sameJSON(t, "the catalog on an Edge already running and on one that just started", alreadyRunning.Rules, startedNow.Rules)
	sameJSON(t, "the ledger on an Edge already running and in the bundle", alreadyRunning.Enrolled, inside.Enrolled)
}

// The size that is remarked on is the size that is sent.
func TestTheSizeSaidIsTheWholeAnswer(t *testing.T) {
	previous := configBundleReadLimit
	configBundleReadLimit = 1000
	t.Cleanup(func() { configBundleReadLimit = previous; bundleSizeLastSaid.Store(0) })
	bundleSizeLastSaid.Store(0)
	if said := noteABundleAnEarlierEdgeCannotRead(1001, "10.0.0.1", time.Now()); !strings.Contains(said, "config_bundle_too_large_for_this_edge") {
		t.Fatalf("one byte past what the Edge reads was remarked on as: %q", said)
	}
}
