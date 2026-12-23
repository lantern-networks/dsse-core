package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/revocation"
)

type riskAuthority struct {
	overlay *revocation.HighRiskOverlay
	ledger  *enrolledinventory.Ledger
	server  *httptest.Server
	audits  []model.AuditLog
	taken   string
}

func newRiskAuthority(t *testing.T) *riskAuthority {
	t.Helper()
	ledger := enrolledinventory.NewLedger()
	for id, tenant := range map[string]string{"laptop-1": "own", "laptop-2": "own", "elsewhere": "other"} {
		if _, err := ledger.Enroll(id, tenant, "", time.Now().UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	a := &riskAuthority{overlay: revocation.NewHighRiskOverlay(), ledger: ledger}
	a.taken = filepath.Join(t.TempDir(), "taken.json")
	a.restart(t)
	return a
}

// restart serves again with nothing but what was saved, and the marks.
func (a *riskAuthority) restart(t *testing.T) {
	t.Helper()
	taken, err := revocation.NewTakenReports(blobstore.FilePersister{Path: a.taken})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerDeviceRiskReport(mux, serverConfig{Evaluator: testEvaluator(), HighRiskOverlay: a.overlay, EnrolledLedger: a.ledger, TakenDeviceRiskReports: taken}, nil, true,
		func(_ context.Context, record model.AuditLog, _ time.Time) { a.audits = append(a.audits, record) })
	a.server = httptest.NewTLSServer(mux)
	t.Cleanup(a.server.Close)
}

func (a *riskAuthority) edge(t *testing.T, outbox string) (*deviceRiskReporter, *revocation.HighRiskOverlay) {
	t.Helper()
	overlay := revocation.NewHighRiskOverlay()
	p, err := newDeviceRiskReporter(a.server.URL+deviceRiskReportPath, a.server.Client(), overlay, blobstore.FilePersister{Path: outbox}, a.ledger.EntryFor, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return p, overlay
}

// detect is a DLP finding on that device that meets a condition by itself.
func (a *riskAuthority) detect(t *testing.T, p *deviceRiskReporter, tenant, device, severity string) {
	t.Helper()
	aggregator := newDLPDeviceRiskAggregator(nil)
	aggregator.raise, aggregator.registrationOf = p.RaiseDetectedRisk, registeredDevice(a.ledger)
	if got := aggregator.Record(device, dlpDetectionRecord{tenantID: tenant, types: []string{"my_number"}, destination: "d"},
		[]model.DLPDeviceRiskCondition{{MinCount: 1, WindowSeconds: 300, Severity: severity}}, time.Now()); !got.Applied || got.Err != nil {
		t.Fatalf("not raised where it was detected: %+v", got)
	}
}

// pull applies the control plane's set as it is now.
func (a *riskAuthority) pull(p *deviceRiskReporter, overlay *revocation.HighRiskOverlay) {
	ask := p.asking()
	p.applyAuthority(overlay, a.overlay.Snapshot(), ask)
}

func (a *riskAuthority) set(t *testing.T, device, severity string) {
	t.Helper()
	if _, err := a.overlay.SetDeviceRiskContext(context.Background(), device, severity); err != nil {
		t.Fatal(err)
	}
}

func riskOf(o *revocation.HighRiskOverlay, id string) string {
	severity, _ := o.IsHighRisk(id)
	return severity
}

// What DLP raised on one Edge is held by the control plane, reaches another Edge, and is cleared from the control
// plane on both.
func TestARiskDLPRaisedIsHeldAndClearedAtTheControlPlane(t *testing.T) {
	cp := newRiskAuthority(t)
	first, firstOverlay := cp.edge(t, filepath.Join(t.TempDir(), "a.json"))
	second, secondOverlay := cp.edge(t, filepath.Join(t.TempDir(), "b.json"))
	cp.detect(t, first, "own", "laptop-1", "high")
	if riskOf(firstOverlay, "laptop-1") != "high" {
		t.Fatal("not in force where it was detected")
	}
	before := cp.overlay.ConfigGeneration()
	first.reportOnce(context.Background())
	if riskOf(cp.overlay, "laptop-1") != "high" || cp.overlay.ConfigGeneration() == before {
		t.Fatal("the control plane does not hold the risk, or does not publish it")
	}
	if len(first.Unreported()) != 0 {
		t.Fatal("a report the control plane took is still pending")
	}
	if len(cp.audits) != 1 || cp.audits[0].TenantID != "own" || cp.audits[0].EventType != "device_risk_changed" || *cp.audits[0].ActorUserID != "system:dlp" {
		t.Fatalf("audit: %+v", cp.audits)
	}
	cp.pull(second, secondOverlay)
	if riskOf(secondOverlay, "laptop-1") != "high" {
		t.Fatal("the other Edge does not hold the risk")
	}
	// What the control plane still holds after a detection needs no report of its own.
	cp.detect(t, second, "own", "laptop-1", "high")
	second.reportOnce(context.Background())
	cp.pull(second, secondOverlay)
	if len(second.Unreported()) != 0 || len(cp.audits) != 1 {
		t.Fatalf("reported again: %v, %d audits", second.Unreported(), len(cp.audits))
	}
	cp.set(t, "laptop-1", "none")
	cp.pull(first, firstOverlay)
	cp.pull(second, secondOverlay)
	if riskOf(firstOverlay, "laptop-1") != "" || riskOf(secondOverlay, "laptop-1") != "" {
		t.Fatal("clearing the risk at the control plane left it on an Edge")
	}
	// And the next abnormal burst is told again.
	cp.detect(t, first, "own", "laptop-1", "high")
	if first.Unreported()["laptop-1"] != "high" {
		t.Fatal("a risk raised after it was cleared is not reported")
	}
}

// An administrator clears the risk, and a new detection comes before this Edge has heard of it: the set the Edge
// holds still has the risk, and it must not be taken as the control plane's answer to the detection.
func TestADetectionAfterTheRiskWasClearedIsTold(t *testing.T) {
	cp := newRiskAuthority(t)
	edge, overlay := cp.edge(t, filepath.Join(t.TempDir(), "o.json"))
	cp.set(t, "laptop-1", "high")
	cp.pull(edge, overlay)
	cp.set(t, "laptop-1", "none")
	cp.detect(t, edge, "own", "laptop-1", "high")
	for i := 0; i < 3; i++ {
		cp.pull(edge, overlay)
		if riskOf(overlay, "laptop-1") != "high" {
			t.Fatalf("pull %d released the device after a new detection", i)
		}
		edge.reportOnce(context.Background())
	}
	if riskOf(cp.overlay, "laptop-1") != "high" || len(cp.audits) != 1 || len(edge.pending) != 0 {
		t.Fatalf("cp=%q audits=%d pending=%v", riskOf(cp.overlay, "laptop-1"), len(cp.audits), edge.pending)
	}
	// The same after a report of this Edge was taken and no set applied since.
	cp.set(t, "laptop-1", "none")
	cp.pull(edge, overlay)
	cp.detect(t, edge, "own", "laptop-1", "high")
	edge.reportOnce(context.Background())
	cp.set(t, "laptop-1", "none")
	cp.detect(t, edge, "own", "laptop-1", "high")
	cp.pull(edge, overlay)
	edge.reportOnce(context.Background())
	if riskOf(cp.overlay, "laptop-1") != "high" {
		t.Fatal("a detection after the taken report was cleared was not told")
	}
}

// A set asked for before the detection arrives after its report was taken.
func TestASetAskedForBeforeTheReportDoesNotReleaseTheDevice(t *testing.T) {
	cp := newRiskAuthority(t)
	edge, overlay := cp.edge(t, filepath.Join(t.TempDir(), "o.json"))
	ask, set := edge.asking(), cp.overlay.Snapshot()
	cp.detect(t, edge, "own", "laptop-1", "high")
	edge.reportOnce(context.Background())
	if len(edge.Unreported()) != 0 {
		t.Fatal("not taken")
	}
	edge.applyAuthority(overlay, set, ask)
	if riskOf(overlay, "laptop-1") != "high" {
		t.Fatal("an answer made before the report released the device")
	}
	edge.authorityUnchanged(overlay, ask)
	if riskOf(overlay, "laptop-1") != "high" {
		t.Fatal("the same answer, seen as unchanged, released the device")
	}
	cp.pull(edge, overlay)
	if riskOf(overlay, "laptop-1") != "high" || len(edge.pending) != 0 {
		t.Fatal("the later answer did not take over")
	}
	cp.set(t, "laptop-1", "none")
	cp.pull(edge, overlay)
	if riskOf(overlay, "laptop-1") != "" {
		t.Fatal("not cleared")
	}
}

// The control plane took the report and its answer was lost. Sent again after an administrator cleared the risk,
// it is not a new detection, also when the control plane was restarted in between.
func TestARepeatedReportDoesNotUndoAClear(t *testing.T) {
	cp := newRiskAuthority(t)
	outbox := filepath.Join(t.TempDir(), "o.json")
	edge, _ := cp.edge(t, outbox)
	cp.detect(t, edge, "own", "laptop-1", "high")
	good := edge.client.Transport
	edge.client = &http.Client{Transport: losesTheAnswer{good}}
	edge.reportOnce(context.Background())
	if riskOf(cp.overlay, "laptop-1") != "high" || len(edge.Unreported()) != 1 {
		t.Fatal("the case is not the one meant")
	}
	cp.set(t, "laptop-1", "none")
	restarted, _ := cp.edge(t, outbox) // before the first repeat empties the outbox
	for name, p := range map[string]*deviceRiskReporter{"the same process": edge, "an Edge restart": restarted} {
		if p.pending["laptop-1"].Sent == nil {
			t.Fatalf("%s: nothing to repeat", name)
		}
		cp.restart(t)
		p.url, p.client = cp.server.URL+deviceRiskReportPath, cp.server.Client()
		p.reportOnce(context.Background())
		if riskOf(cp.overlay, "laptop-1") != "" || len(cp.audits) != 1 {
			t.Fatalf("%s: a repeat raised the risk to %q, %d audits", name, riskOf(cp.overlay, "laptop-1"), len(cp.audits))
		}
	}
}

// The control plane took "high", its answer was lost and an administrator cleared it. A later "medium" detection is
// told as what it is: the "high" goes with its own report, and does not come back with this one.
func TestALaterDetectionDoesNotCarryAnAnsweredOne(t *testing.T) {
	for _, lost := range []bool{false, true} {
		cp := newRiskAuthority(t)
		edge, overlay := cp.edge(t, filepath.Join(t.TempDir(), "o.json"))
		good := edge.client
		if lost {
			edge.client = &http.Client{Transport: losesTheAnswer{good.Transport}}
		}
		cp.detect(t, edge, "own", "laptop-1", "high")
		edge.reportOnce(context.Background())
		edge.client = good
		cp.set(t, "laptop-1", "none")
		cp.detect(t, edge, "own", "laptop-1", "medium")
		if riskOf(overlay, "laptop-1") != "high" {
			t.Fatal("not enforced where it was detected while the answer is unknown")
		}
		for i := 0; i < 2; i++ {
			cp.pull(edge, overlay)
			edge.reportOnce(context.Background())
		}
		cp.pull(edge, overlay)
		if riskOf(cp.overlay, "laptop-1") != "medium" || riskOf(overlay, "laptop-1") != "medium" || len(edge.pending) != 0 {
			t.Fatalf("answer lost=%v: cp=%q edge=%q pending=%v", lost, riskOf(cp.overlay, "laptop-1"), riskOf(overlay, "laptop-1"), edge.pending)
		}
	}
}

// Detections that never pause, one between each request for the set and its answer: the first set asked for after
// the first of them that lacks the risk has it reported, and none of those sets releases the device.
func TestDetectionsThatDoNotPauseAreStillTold(t *testing.T) {
	cp := newRiskAuthority(t)
	edge, overlay := cp.edge(t, filepath.Join(t.TempDir(), "o.json"))
	cp.set(t, "laptop-1", "high")
	cp.pull(edge, overlay)
	pull := func() {
		ask, set := edge.asking(), cp.overlay.Snapshot()
		cp.detect(t, edge, "own", "laptop-1", "high")
		edge.applyAuthority(overlay, set, ask)
		edge.reportOnce(context.Background())
		if riskOf(overlay, "laptop-1") != "high" {
			t.Fatal("released while detections go on")
		}
	}
	for i := 0; i < 3; i++ { // held at the control plane: there is nothing to tell
		pull()
		if len(cp.audits) != 0 || edge.pending["laptop-1"] == nil || edge.pending["laptop-1"].Next == nil {
			t.Fatalf("a set asked for before the last detection answered it: %d audits, pending=%v", len(cp.audits), edge.pending)
		}
	}
	cp.set(t, "laptop-1", "none")
	cp.detect(t, edge, "own", "laptop-1", "high")
	pull()
	if riskOf(cp.overlay, "laptop-1") != "high" || len(cp.audits) != 1 {
		t.Fatalf("other Edges do not have the risk: cp=%q, %d audits", riskOf(cp.overlay, "laptop-1"), len(cp.audits))
	}
	for i := 0; i < 3; i++ {
		pull()
	}
	cp.pull(edge, overlay)
	if len(cp.audits) != 1 || len(edge.pending) != 0 {
		t.Fatalf("%d audits, pending=%v", len(cp.audits), edge.pending)
	}
}

// A set as large as its marks need once is read, and brings a new revocation with it.
func TestManyDeviceRisksDoNotKeepARevocationFromAnEdge(t *testing.T) {
	marks := revocation.NewHighRiskOverlay()
	many := map[string]string{}
	for i := 0; i < 100000; i++ {
		many[fmt.Sprintf("device-%029d", i)] = "high"
	}
	marks.ReplaceSynced(many)
	revoked := revocation.NewAdmissionRevocations()
	revoked.Revoke("stolen", "admin")
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: newAdminAuthStore(), AdmissionRevocations: revoked, HighRiskOverlay: marks})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer lab")
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	source := revocationSource{url: server.URL, client: server.Client(), status: &revocationSyncStatus{}}
	feed, err := source.fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if feed.Revoked["stolen"] == "" || len(feed.deviceMarks()) != len(many) || len(feed.HighRisk) != 0 {
		t.Fatalf("revoked=%v marks=%d also=%d", feed.Revoked, len(feed.deviceMarks()), len(feed.HighRisk))
	}
	many = map[string]string{}
	for i := 0; i < 200000; i++ {
		many[fmt.Sprintf("device-%029d", i)] = "high"
	}
	marks.ReplaceSynced(many)
	if _, err := source.fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("an answer too large to read is not named as one: %v", err)
	}
}

type losesTheAnswer struct{ http.RoundTripper }

func (l losesTheAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.RoundTripper.RoundTrip(r)
	if err == nil {
		resp.Body.Close()
		err = errors.New("the connection was lost")
	}
	return nil, err
}

// The device was removed, and another organization's took its name: neither the control plane nor the Edge applies
// to it what was found on the first.
func TestAReportStaysWithTheRegistrationItWasMadeOn(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	for _, tenant := range []string{"other", "own"} {
		cp := newRiskAuthority(t)
		edge, overlay := cp.edge(t, filepath.Join(t.TempDir(), "o.json"))
		cp.detect(t, edge, "own", "laptop-1", "high")
		if _, err := cp.ledger.RemoveChecked("laptop-1", now); err != nil {
			t.Fatal(err)
		}
		held := *edge.pending["laptop-1"].Next
		if held.Registration == "" {
			t.Fatal("the report does not name the registration")
		}
		if known, err := edge.send(context.Background(), "laptop-1", held); known || err != nil {
			t.Fatalf("taken for a removed device: %v %v", known, err)
		}
		if _, err := cp.ledger.RemoveChecked("laptop-1", now); err == nil {
			t.Fatal("removed twice")
		}
		cp.ledger = enrolledinventory.NewLedger()
		if _, err := cp.ledger.Enroll("laptop-1", tenant, "", now); err != nil {
			t.Fatal(err)
		}
		cp.restart(t)
		edge.url, edge.client, edge.enrolled = cp.server.URL+deviceRiskReportPath, cp.server.Client(), cp.ledger.EntryFor
		if known, err := edge.send(context.Background(), "laptop-1", held); known || err != nil {
			t.Fatalf("taken for a device enrolled later in %q: %v %v", tenant, known, err)
		}
		edge.reportOnce(context.Background())
		edge.authorityUnchanged(overlay, edge.asking())
		if riskOf(cp.overlay, "laptop-1") != "" || len(cp.audits) != 0 || riskOf(overlay, "laptop-1") != "" || len(edge.pending) != 0 {
			t.Fatalf("%q: cp=%q audits=%d edge=%q pending=%v", tenant, riskOf(cp.overlay, "laptop-1"), len(cp.audits), riskOf(overlay, "laptop-1"), edge.pending)
		}
	}
}

// A mark from before devices and people were told apart reaches the Edge as it was written, and no device whose
// name differs from it only in case.
func TestAnUnattributedMarkIsNotAnotherSpellingsOnTheEdge(t *testing.T) {
	feed := revocationFeed{DeviceRiskVersion: 1, DeviceRisk: map[string]string{"laptop-1": "high"}, Authoritative: true,
		HighRisk: map[string]string{"laptop-1": "high", "Kim": "high"}, UserRiskVersion: 1, LegacyRiskVersion: 1, LegacyUnattributed: map[string]string{"Kim": "high"}}
	overlay := revocation.NewHighRiskOverlay()
	if err := applyUserRiskFeed(overlay, feed); err != nil {
		t.Fatal(err)
	}
	(*deviceRiskReporter)(nil).applyAuthority(overlay, feed.deviceMarks(), 1)
	if riskOf(overlay, "Kim") != "high" || riskOf(overlay, "laptop-1") != "high" || riskOf(overlay, "kim") != "" {
		t.Fatalf("Kim=%q kim=%q", riskOf(overlay, "Kim"), riskOf(overlay, "kim"))
	}
	feed.DeviceRiskVersion, feed.DeviceRisk = 0, nil
	if len(feed.deviceMarks()) != 2 {
		t.Fatal("the marks of a control plane on an earlier release are not read")
	}
}

// The control plane is away: a set that does not have the mark, and a restart, do not release the device.
func TestAnUnreportedRiskSurvivesAPulledSetAndARestart(t *testing.T) {
	cp := newRiskAuthority(t)
	outbox := filepath.Join(t.TempDir(), "outbox.json")
	edge, overlay := cp.edge(t, outbox)
	good := edge.url
	edge.url = "https://127.0.0.1:1" + deviceRiskReportPath
	cp.detect(t, edge, "own", " Laptop-1 ", "HIGH")
	edge.reportOnce(context.Background())
	edge.applyAuthority(overlay, map[string]string{"laptop-2": "medium", "laptop-1": "medium"}, edge.asking())
	if riskOf(overlay, "laptop-1") != "high" || riskOf(overlay, "laptop-2") != "medium" {
		t.Fatalf("after an unrelated set: %v", overlay.Snapshot())
	}
	restarted, fresh := cp.edge(t, outbox)
	if riskOf(fresh, "laptop-1") != "high" {
		t.Fatal("the restart released the device")
	}
	restarted.url = good
	// The set was asked for before the report was taken, and arrives after.
	ask := restarted.asking()
	restarted.reportOnce(context.Background())
	restarted.applyAuthority(fresh, map[string]string{}, ask)
	if riskOf(fresh, "laptop-1") != "high" || riskOf(cp.overlay, "laptop-1") != "high" {
		t.Fatal("an answer made before the report released the device")
	}
	if again, _ := cp.edge(t, outbox); len(again.Unreported()) != 0 {
		t.Fatal("a report that was taken came back after a restart")
	}
}

// The pulling loop itself keeps what is unreported.
func TestTheRevocationPullKeepsAnUnreportedRisk(t *testing.T) {
	served := make(chan struct{}, 8)
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(revocationFeed{Generation: 9, Epoch: "e", Authoritative: true, HighRisk: map[string]string{"laptop-2": "high"}})
		served <- struct{}{}
	}))
	defer cp.Close()
	overlay := revocation.NewHighRiskOverlay()
	raised, err := newDeviceRiskReporter("", nil, overlay, nil, nil, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raised.RaiseDetectedRisk(dlpRiskOwner{"own", "laptop-1"}, "", "high"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	src := revocationSource{url: cp.URL, token: "t", interval: time.Hour, client: cp.Client(), raised: raised}
	go func() { src.run(ctx, revocation.NewAdmissionRevocations(), overlay); close(done) }()
	<-served
	for i := 0; i < 400 && riskOf(overlay, "laptop-2") == ""; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if riskOf(overlay, "laptop-1") != "high" || riskOf(overlay, "laptop-2") != "high" {
		t.Fatalf("after the pull: %v", overlay.Snapshot())
	}
}

func TestADeviceTheControlPlaneDoesNotHaveIsDroppedInTheEnd(t *testing.T) {
	cp := newRiskAuthority(t)
	edge, _ := cp.edge(t, filepath.Join(t.TempDir(), "o.json"))
	cp.detect(t, edge, "own", "deleted", "high")
	edge.reportOnce(context.Background())
	if len(edge.Unreported()) != 1 {
		t.Fatal("a device whose enrolment may not have arrived was given up at once")
	}
	edge.pending["deleted"].Sent.RaisedAt = time.Now().Add(-2 * deviceRiskReportGivesUpAfter)
	edge.reportOnce(context.Background())
	if len(edge.Unreported()) != 0 {
		t.Fatal("a device the control plane does not have is reported for ever")
	}
}

func TestWhoMayReportADeviceRisk(t *testing.T) {
	old := auditIngestAuthorityMap
	defer func() { auditIngestAuthorityMap = old }()
	auditIngestAuthorityMap = &auditIngestAuthority{byEdge: map[string][]string{"edge-test": {"own"}}}
	ledger := enrolledinventory.NewLedger()
	for id, tenant := range map[string]string{"laptop-1": "own", "elsewhere": "other"} {
		if _, err := ledger.Enroll(id, tenant, "", time.Now().UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	own, _ := ledger.EntryFor("laptop-1")
	other, _ := ledger.EntryFor("elsewhere")
	report := func(id, tenant, registration, device, severity string) string {
		raw, _ := json.Marshal(deviceRiskReport{ReportID: id, TenantID: tenant, Registration: registration, DeviceID: device, Severity: severity})
		return string(raw)
	}
	overlay := revocation.NewHighRiskOverlay()
	config := serverConfig{Evaluator: testEvaluator(), HighRiskOverlay: overlay, EnrolledLedger: ledger}
	mux := http.NewServeMux()
	registerDeviceRiskReport(mux, config, nil, false, nil)
	for _, tc := range []struct {
		name, body, cert string
		want             int
	}{
		{"anonymous", report("1", "own", own.Registration, "laptop-1", "high"), "", 403},
		{"a certificate of that name from another authority", report("1", "own", own.Registration, "laptop-1", "high"), "namesake", 403},
		{"another organization's device", report("1", "other", other.Registration, "elsewhere", "high"), "edge", 403},
		{"another organization's device as its own", report("1", "own", other.Registration, "elsewhere", "high"), "edge", 422},
		{"no such device", report("1", "own", "", "nobody", "high"), "edge", 422},
		{"an earlier registration", report("1", "own", "earlier", "laptop-1", "high"), "edge", 422},
		{"no registration", report("1", "own", "", "laptop-1", "high"), "edge", 422},
		{"no organization", report("1", "", own.Registration, "laptop-1", "high"), "edge", 400},
		{"no identifier", report("", "own", own.Registration, "laptop-1", "high"), "edge", 400},
		{"clearing", report("1", "own", own.Registration, "laptop-1", "none"), "edge", 400},
		{"unknown severity", report("1", "own", own.Registration, "laptop-1", "severe"), "edge", 400},
		{"trailing", report("1", "own", own.Registration, "laptop-1", "high") + "{}", "edge", 400},
		{"allowed", report("1", "own", own.Registration, "laptop-1", "high"), "edge", 200},
		{"lower than what is held", report("2", "own", own.Registration, "laptop-1", "medium"), "edge", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := riskOf(overlay, "laptop-1")
			req := httptest.NewRequest("POST", deviceRiskReportPath, strings.NewReader(tc.body))
			switch tc.cert {
			case "edge":
				req.TLS = requestFromTheOperatorsEdgeForTest(t, http.MethodPost, "/", "edge-test").TLS
			case "namesake":
				req.TLS = reqWithClientCertCN("edge-test").TLS
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if after := riskOf(overlay, "laptop-1"); tc.want != 200 && after != before {
				t.Fatalf("a refused report changed the risk to %q", after)
			}
		})
	}
	if riskOf(overlay, "laptop-1") != "high" || riskOf(overlay, "elsewhere") != "" {
		t.Fatalf("held: %v", overlay.Snapshot())
	}
	config.ConfigSourceURL = "https://cp.invalid"
	edge := http.NewServeMux()
	registerDeviceRiskReport(edge, config, nil, true, nil)
	w := httptest.NewRecorder()
	edge.ServeHTTP(w, httptest.NewRequest("POST", deviceRiskReportPath, strings.NewReader(`{}`)))
	if w.Code != 404 {
		t.Fatal("an Edge takes the reports of the authority")
	}
}

// The reporter does nothing unless DLP raises through it and the pull keeps what it holds.
func TestTheDeviceRiskReporterIsWired(t *testing.T) {
	for file, lines := range map[string][]string{
		"main.go": {"revSrc.raised = deviceRisks", "go deviceRisks.run(", "DeviceRiskReporter:                 deviceRisks,",
			"registerDeviceRiskReport(mux, config, tcaReg,",
			"enrolledLedger.EntryFor, log.Printf)", "go keepClearingRisksOfRemoved(context.Background(), highRiskOverlay, deviceInventory, enrolledLedger,", "TakenDeviceRiskReports:             takenDeviceRiskReports,"},
		"edge_runtime_stages.go":           {"dlpDeviceRisk.raise = config.DeviceRiskReporter.RaiseDetectedRisk", "registrationOf = registeredDevice(config.EnrolledLedger)"},
		"admin_device_admission_routes.go": {"feed.DeviceRiskVersion, feed.DeviceRisk = 1, devices", "feed.HighRisk = config.HighRiskOverlay.Snapshot()"},
		"revocation_sync.go":               {"ask := s.raised.asking()", "s.raised.authorityUnchanged(highRisk, ask)", "applyAuthority(highRisk, feed.deviceMarks(), ask)"},
	} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range lines {
			if !strings.Contains(string(body), line) {
				t.Errorf("%s no longer has %q", file, line)
			}
		}
	}
}
