package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/revocation"
)

func at(days int) string {
	return time.Now().UTC().AddDate(0, 0, days).Format(time.RFC3339)
}

// riskConsole is an administrator of an authority whose marks are in a file that can be made to fail.
type riskConsole struct {
	overlay *revocation.HighRiskOverlay
	ledger  *enrolledinventory.Ledger
	marks   *failableMarks
	handler http.Handler
}

type failableMarks struct {
	blobstore.FilePersister
	fail   bool
	during func()
}

func (p *failableMarks) Save(b []byte) error {
	if p.fail {
		return errors.New("the store is away")
	}
	if p.during != nil {
		p.during()
	}
	return p.FilePersister.Save(b)
}

func newRiskConsole(t *testing.T, ledger *enrolledinventory.Ledger, saved string) *riskConsole {
	t.Helper()
	c := &riskConsole{overlay: revocation.NewHighRiskOverlay(), ledger: ledger,
		marks: &failableMarks{FilePersister: blobstore.FilePersister{Path: filepath.Join(t.TempDir(), "marks.json")}}}
	if saved != "" {
		if err := c.marks.Save([]byte(saved)); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.overlay.SetPersister(c.marks); err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c.handler = newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: newAdminAuthStore(), AdmissionRevocations: revocation.NewAdmissionRevocations(),
		HighRiskOverlay: c.overlay, EnrolledLedger: ledger, DeviceStore: devicestore.NewStore(), Writer: writer, AdminAuditOutbox: &recordingAdminAuditOutboxDeadReader{}})
	return c
}

func (c *riskConsole) call(t *testing.T, want int, method, path string) {
	t.Helper()
	if w := doAdmin(t, c.handler, method, path, ""); w.Code != want {
		t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
}

func (c *riskConsole) mark(t *testing.T, severity string) {
	t.Helper()
	if _, err := c.overlay.SetDeviceRiskContext(context.Background(), "laptop-1", severity); err != nil {
		t.Fatal(err)
	}
}

func enrolledLaptop(t *testing.T) *enrolledinventory.Ledger {
	t.Helper()
	ledger := enrolledinventory.NewLedger()
	if _, err := ledger.Enroll("laptop-1", "tenant_lab_001", "", at(0)); err != nil {
		t.Fatal(err)
	}
	return ledger
}

const (
	aLaptop       = "/admin/enrolled-devices/laptop-1"
	enrolAgain    = aLaptop + "/allow-reenrolment"
	highOnLaptop1 = `{"schema_version":"high_risk_overlay_state.v2","devices":{"laptop-1":"high"}}`
)

// A device that was not removed keeps its risk through everything done to it, in whatever order a control plane that
// has just started meets it: also a device of the static list, whose enrolment is dated anew at every start.
func TestADeviceNotRemovedKeepsItsRisk(t *testing.T) {
	static := func(now string) *enrolledinventory.Ledger {
		ledger := enrolledinventory.NewLedger()
		ledger.SeedFromStatic(map[string]struct{}{"laptop-1": {}}, now)
		return ledger
	}
	for name, ledger := range map[string]*enrolledinventory.Ledger{"enrolled": enrolledLaptop(t), "from the static list": static(at(0))} {
		t.Run(name, func(t *testing.T) {
			for _, sweepFirst := range []bool{true, false} {
				c := newRiskConsole(t, ledger, highOnLaptop1)
				sweep := func() {
					if err := clearRisksOfRemoved(context.Background(), c.overlay, nil, c.ledger, time.Now().Add(riskOfRemovedKept+time.Hour)); err != nil {
						t.Fatal(err)
					}
				}
				if sweepFirst {
					sweep()
				}
				if _, _, err := ledger.AllowReenrolment("laptop-1", "", at(0)); err != nil {
					t.Fatal(err)
				}
				ledger.SetEnabled("laptop-1", false, at(0))
				ledger.SetEnabled("laptop-1", true, at(0))
				sweep()
				if got := riskOf(c.overlay, "laptop-1"); got != "high" {
					t.Fatalf("sweepFirst=%v: %q", sweepFirst, got)
				}
			}
		})
	}
}

// A control plane of 0.5.2 leads for a while: it removes the device, permits the name again and an administrator sets
// a risk on the new device. It writes only the marks. The next leader keeps that risk.
func TestARiskSetWhileAnEarlierReleaseLedIsKept(t *testing.T) {
	c := newRiskConsole(t, enrolledLaptop(t), "")
	c.mark(t, "medium")
	if _, err := c.ledger.RemoveChecked("laptop-1", at(0)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ledger.AllowReenrolment("laptop-1", "tenant_lab_001", at(0)); err != nil {
		t.Fatal(err)
	}
	if err := c.marks.Save([]byte(highOnLaptop1)); err != nil {
		t.Fatal(err)
	}
	if err := c.overlay.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if err := clearRisksOfRemoved(context.Background(), c.overlay, nil, c.ledger, time.Now().Add(riskOfRemovedKept+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := riskOf(c.overlay, "laptop-1"); got != "high" {
		t.Fatalf("the risk set on the device now enrolled is %q", got)
	}
}

// The name is another device's only once the removed one's risk is off, in memory and in the store.
func TestARemovalIsNotLiftedWhileItsRiskIsHeld(t *testing.T) {
	c := newRiskConsole(t, enrolledLaptop(t), highOnLaptop1)
	c.marks.fail = true
	c.call(t, http.StatusOK, "DELETE", aLaptop) // the removal does not wait for the risk store
	c.call(t, http.StatusServiceUnavailable, "POST", enrolAgain)
	if _, removed := deviceRemoved(c.ledger, "laptop-1"); !removed {
		t.Fatal("the removal was lifted with its risk still held")
	}
	c.marks.fail = false
	c.call(t, http.StatusOK, "POST", enrolAgain)
	if _, removed := deviceRemoved(c.ledger, "laptop-1"); removed || riskOf(c.overlay, "laptop-1") != "" {
		t.Fatalf("removed=%v risk=%q", removed, riskOf(c.overlay, "laptop-1"))
	}
	if err := c.overlay.ReloadFromStore(); err != nil || riskOf(c.overlay, "laptop-1") != "" {
		t.Fatalf("read back: %q, %v", riskOf(c.overlay, "laptop-1"), err)
	}
	// Its own risk is its own, and permitting it again without a removal keeps it.
	c.mark(t, "medium")
	c.call(t, http.StatusOK, "POST", enrolAgain)
	if got := riskOf(c.overlay, "laptop-1"); got != "medium" {
		t.Fatalf("after a permission without a removal: %q", got)
	}
}

// The mark of a removed device is kept while an Edge may not have heard of the removal, and goes before the inventory
// forgets it.
func TestTheRiskOfARemovedDeviceIsClearedLater(t *testing.T) {
	ledger := enrolledLaptop(t)
	if _, err := ledger.Enroll("laptop-2", "tenant_lab_001", "", at(0)); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.RemoveChecked("laptop-1", at(0)); err != nil {
		t.Fatal(err)
	}
	c := newRiskConsole(t, ledger, `{"schema_version":"high_risk_overlay_state.v2","devices":{"laptop-1":"high","laptop-2":"high","expected":"high"}}`)
	before := c.overlay.ConfigGeneration()
	sweep := func(after time.Duration) {
		t.Helper()
		if err := clearRisksOfRemoved(context.Background(), c.overlay, nil, ledger, time.Now().Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	sweep(riskOfRemovedKept - time.Hour)
	if riskOf(c.overlay, "laptop-1") != "high" {
		t.Fatal("cleared while an Edge may not know of the removal")
	}
	sweep(riskOfRemovedKept + time.Hour)
	if riskOf(c.overlay, "laptop-1") != "" || riskOf(c.overlay, "laptop-2") != "high" || riskOf(c.overlay, "expected") != "high" {
		t.Fatal(c.overlay.Snapshot())
	}
	if c.overlay.ConfigGeneration() <= before {
		t.Fatal("an Edge applies only a newer generation")
	}
	if riskOfRemovedKept >= 90*24*time.Hour {
		t.Fatal("the inventory forgets the removal first, and the next device of the name has the risk")
	}
}

// A report, a removal and its lifting do not overlap: each waits for the one before it, so the device a report was
// found to be about is the one its mark is saved for.
func TestAReportAndARemovalWaitForEachOther(t *testing.T) {
	c := newRiskConsole(t, enrolledLaptop(t), "")
	entry, _ := c.ledger.EntryFor("laptop-1")
	mux := http.NewServeMux()
	registerDeviceRiskReport(mux, serverConfig{Evaluator: testEvaluator(), HighRiskOverlay: c.overlay, EnrolledLedger: c.ledger}, nil, true, nil)
	report := func(severity, id string) int {
		body, _ := json.Marshal(deviceRiskReport{ReportID: id, TenantID: "tenant_lab_001", Registration: entry.Registration, DeviceID: "laptop-1", Severity: severity})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", deviceRiskReportPath, bytes.NewReader(body)))
		return w.Code
	}
	for name, act := range map[string]func(){
		"a report":  func() { report("medium", "r0") },
		"a lifting": func() { doAdmin(t, c.handler, "POST", enrolAgain, "") },
		"a removal": func() { doAdmin(t, c.handler, "DELETE", aLaptop, "") },
	} {
		release := c.overlay.HoldDeviceRegistrations()
		done := make(chan struct{})
		go func() { defer close(done); act() }()
		select {
		case <-done:
			t.Errorf("%s did not wait", name)
		case <-time.After(100 * time.Millisecond):
		}
		release()
		<-done
	}
	// And what a report found is still so while its mark is saved.
	entry, _ = c.ledger.EntryFor("laptop-1")
	if entry.RemovedAt != "" {
		c.call(t, http.StatusOK, "POST", enrolAgain)
		entry, _ = c.ledger.EntryFor("laptop-1")
	}
	held := make(chan struct{})
	saved := false
	c.marks.during = func() {
		saved = true
		go func() { c.overlay.HoldDeviceRegistrations()(); close(held) }()
		select {
		case <-held:
			t.Error("the registrations were let go before the mark was saved")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if code := report("high", "r1"); code != http.StatusOK || !saved {
		t.Fatalf("%d, saved=%v", code, saved)
	}
	c.marks.during = nil
	<-held
	// All three were done, in some order; the device of the name now has only what was reported of it.
	doAdmin(t, c.handler, "DELETE", aLaptop, "")
	c.call(t, http.StatusOK, "POST", enrolAgain)
	if got := riskOf(c.overlay, "laptop-1"); got != "" {
		t.Fatalf("the next device of the name starts with %q", got)
	}
	if now, _ := c.ledger.EntryFor("laptop-1"); now.Registration == entry.Registration {
		t.Fatal("the same registration; the rest would prove nothing")
	}
	if code := report("critical", "r2"); code != http.StatusUnprocessableEntity || riskOf(c.overlay, "laptop-1") != "" {
		t.Fatalf("a late report of the removed device: %d, %q", code, riskOf(c.overlay, "laptop-1"))
	}
}

// Through the routes: a deletion takes the device off the list, and leaves the mark the Edges have until they hear of
// the removal. Permitting the name again ends it in the feed, of a generation an Edge applies, and in the runtime record
// a decision reads.
func TestDeletingADeviceEndsItsRiskEverywhere(t *testing.T) {
	ledger := enrolledinventory.NewLedger()
	if _, err := ledger.Enroll("laptop-1", "tenant_lab_001", "", at(0)); err != nil {
		t.Fatal(err)
	}
	overlay, devices := revocation.NewHighRiskOverlay(), devicestore.NewStore()
	if _, err := devices.Register(model.Device{ID: "laptop-1", TenantID: "tenant_lab_001"}, testEvaluator().PolicyBundle, time.Now()); err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: newAdminAuthStore(), AdmissionRevocations: revocation.NewAdmissionRevocations(),
		HighRiskOverlay: overlay, EnrolledLedger: ledger, DeviceStore: devices, Writer: writer, AdminAuditOutbox: &recordingAdminAuditOutboxDeadReader{}})
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := doAdmin(t, h, method, path, body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w
	}
	feed := func() (f revocationFeed) {
		if err := json.Unmarshal(call("GET", "/admin/revocations?"+deviceRiskFeedQuery+"=1", "").Body.Bytes(), &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	call("POST", "/admin/risk-signals", `{"entity_type":"device","entity_id":"laptop-1","severity":"high"}`)
	dev, _ := devices.Get("laptop-1")
	before := feed()
	if before.DeviceRisk["laptop-1"] != "high" || dev.Metadata["risk_state_severity"] != "high" {
		t.Fatalf("not set: %v %v", before.DeviceRisk, dev.Metadata)
	}
	call("DELETE", "/admin/enrolled-devices/laptop-1", "")
	if kept := feed(); kept.DeviceRisk["laptop-1"] != "high" {
		t.Fatalf("an Edge that has not heard of the removal lets the device through: %v", kept.DeviceRisk)
	}
	if listed := call("GET", "/admin/risk-signals", "").Body.String(); strings.Contains(listed, "laptop-1") {
		t.Fatalf("a removed device is listed: %s", listed)
	}
	call("POST", "/admin/enrolled-devices/laptop-1/allow-reenrolment", "")
	if dev, _ := devices.Get("laptop-1"); dev.Metadata["risk_state_severity"] != "none" || dev.Metadata["admin_high_risk"] != false {
		t.Fatalf("the runtime record keeps it: %v", dev.Metadata)
	}
	after := feed()
	if len(after.DeviceRisk) != 0 || after.Generation <= before.Generation {
		t.Fatalf("an Edge keeps it: %v, generation %d then %d", after.DeviceRisk, before.Generation, after.Generation)
	}
	req := enrichDecisionRequestWithRisk(model.DecisionRequest{TenantID: "tenant_lab_001", DeviceID: "laptop-1"}, devices, overlay, ledger)
	if (req.RiskStateSeverity != "" && req.RiskStateSeverity != "none") || req.AdminHighRisk {
		t.Fatalf("a decision about the new registration has %q, high=%v", req.RiskStateSeverity, req.AdminHighRisk)
	}
}
