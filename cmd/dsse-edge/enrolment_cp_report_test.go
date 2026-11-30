package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// The report reaches the control plane, carrying the tenant the device enrolled into — not whatever tenant
// the CP would otherwise infer. Filing it unassigned is a different and wrong claim. It is made at the machine door,
// where the control plane tells the Edge by its certificate, with the organization in the body (thirteenth review
// of 2026-11-20): not with a bearer, which does not say which Edge reports. And over https only (fifteenth review):
// these control planes are TLS servers.
func TestEnrolmentReportNamesTheTenantToTheControlPlane(t *testing.T) {
	var gotPath, gotTenant, gotAuth string
	var gotBody map[string]any
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotTenant, gotAuth = r.URL.Path, r.Header.Get("X-Operate-Tenant"), r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer cp.Close()

	rep := &enrolmentCPReporter{url: cp.URL, machineURL: cp.URL + "/enrolment-report", machineClient: cp.Client(),
		outboxPath: filepath.Join(t.TempDir(), "outbox.jsonl")}
	rep.Report(enrolmentReport{Identity: "conn-lab-1", TenantID: "tenant_a", Group: "default", Note: "via POST /enroll"})

	if gotPath != "/enrolment-report" {
		t.Fatalf("path = %q, want the machine door", gotPath)
	}
	if gotTenant != "" || gotBody["tenant_id"] != "tenant_a" {
		t.Fatalf("X-Operate-Tenant = %q, body tenant = %v; want the organization in the body", gotTenant, gotBody["tenant_id"])
	}
	if gotAuth != "" {
		t.Fatalf("a report carried a bearer (%q): the machine door is told the Edge by its certificate", gotAuth)
	}
	if gotBody["identity"] != "conn-lab-1" || gotBody["group"] != "default" {
		t.Fatalf("body = %#v", gotBody)
	}
	if _, err := os.Stat(rep.outboxPath); !os.IsNotExist(err) {
		t.Fatalf("a delivered report must not be queued; outbox exists")
	}
}

// THE POINT OF THE WHOLE FILE: a control plane that is away costs a retry, not a device. The report is
// queued durably and delivered when the CP comes back.
func TestEnrolmentReportSurvivesAnUnreachableControlPlane(t *testing.T) {
	var mu sync.Mutex
	up := false
	var delivered []string
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !up {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		delivered = append(delivered, body["identity"].(string))
		w.WriteHeader(http.StatusOK)
	}))
	defer cp.Close()

	outbox := filepath.Join(t.TempDir(), "outbox.jsonl")
	rep := &enrolmentCPReporter{url: cp.URL, machineURL: cp.URL + "/enrolment-report", machineClient: cp.Client(), outboxPath: outbox}

	rep.Report(enrolmentReport{Identity: "mac-dev-1", TenantID: "tenant_a"})
	raw, err := os.ReadFile(outbox)
	if err != nil {
		t.Fatalf("the report must be QUEUED when the CP refuses: %v", err)
	}
	if !strings.Contains(string(raw), "mac-dev-1") {
		t.Fatalf("outbox = %q, want the queued identity", raw)
	}

	mu.Lock()
	up = true
	mu.Unlock()
	rep.drainOnce(context.Background())

	mu.Lock()
	got := append([]string(nil), delivered...)
	mu.Unlock()
	if len(got) != 1 || got[0] != "mac-dev-1" {
		t.Fatalf("delivered = %v, want [mac-dev-1] once the CP is back", got)
	}
	if _, err := os.Stat(outbox); !os.IsNotExist(err) {
		t.Fatalf("a delivered report must be removed from the outbox")
	}
}

// The queue survives a restart: it is a file, and a new reporter over the same path delivers what the old
// one could not. This is the case the outbox exists for — the Edge restarting while the CP is down.
func TestEnrolmentOutboxSurvivesAProcessRestart(t *testing.T) {
	dir := t.TempDir()
	outbox := filepath.Join(dir, "outbox.jsonl")

	down := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	first := &enrolmentCPReporter{url: down.URL, machineURL: down.URL + "/enrolment-report", machineClient: down.Client(), outboxPath: outbox}
	first.Report(enrolmentReport{Identity: "win-dev-1", TenantID: "tenant_a"})
	down.Close()

	var delivered []string
	upSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		delivered = append(delivered, body["identity"].(string))
		w.WriteHeader(http.StatusOK)
	}))
	defer upSrv.Close()

	// A different reporter instance — as after a restart — over the same durable path.
	second := &enrolmentCPReporter{url: upSrv.URL, machineURL: upSrv.URL + "/enrolment-report", machineClient: upSrv.Client(), outboxPath: outbox}
	second.drainOnce(context.Background())

	if len(delivered) != 1 || delivered[0] != "win-dev-1" {
		t.Fatalf("delivered = %v, want the report queued before the restart", delivered)
	}
}

// A settled refusal is not retried for ever. 409/404 mean the identity is unassigned or owned elsewhere —
// an operator decision this Edge cannot resolve by asking again.
func TestEnrolmentReportDoesNotRetryASettledRefusal(t *testing.T) {
	calls := 0
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusConflict)
	}))
	defer cp.Close()

	outbox := filepath.Join(t.TempDir(), "outbox.jsonl")
	rep := &enrolmentCPReporter{url: cp.URL, machineURL: cp.URL + "/enrolment-report", machineClient: cp.Client(), outboxPath: outbox}
	rep.Report(enrolmentReport{Identity: "someone-elses-device", TenantID: "tenant_a"})

	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
	if _, err := os.Stat(outbox); !os.IsNotExist(err) {
		t.Fatalf("a 409 must NOT be queued: retrying cannot change an ownership decision")
	}
}

// A reporter with no control plane does nothing at all, so an Edge that is its own authority is unchanged.
func TestEnrolmentReportIsInertWithoutAControlPlane(t *testing.T) {
	var nilReporter *enrolmentCPReporter
	nilReporter.Report(enrolmentReport{Identity: "x", TenantID: "t"}) // must not panic

	outbox := filepath.Join(t.TempDir(), "outbox.jsonl")
	empty := &enrolmentCPReporter{outboxPath: outbox}
	empty.Report(enrolmentReport{Identity: "x", TenantID: "t"})
	if _, err := os.Stat(outbox); !os.IsNotExist(err) {
		t.Fatalf("no control plane means nothing to report and nothing to queue")
	}
}

// The drain loop stops with its context, so it does not outlive the process it belongs to.
func TestEnrolmentDrainStopsWithItsContext(t *testing.T) {
	rep := &enrolmentCPReporter{outboxPath: filepath.Join(t.TempDir(), "o.jsonl"), url: "https://cp.invalid"}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rep.drain(ctx, 10*time.Millisecond); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not stop when its context was cancelled")
	}
}

// Tenth review of 2026-11-19: a report says what the enrolment was made under — the registration and the
// permission — through the outbox, so that the control plane records it on that registration and permission and
// on no other, however late it arrives.
func TestAReportSaysWhatTheEnrolmentWasMadeUnder(t *testing.T) {
	var mu sync.Mutex
	up := false
	var got map[string]any
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !up {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
	}))
	defer cp.Close()
	outbox := filepath.Join(t.TempDir(), "outbox.jsonl")
	for range 1 {
		rep := &enrolmentCPReporter{url: cp.URL, machineURL: cp.URL + "/enrolment-report", machineClient: cp.Client(), outboxPath: outbox}
		grant := 2
		mu.Lock()
		up, got = false, nil
		mu.Unlock()
		rep.Report(enrolmentReport{Identity: "laptop", TenantID: "org", Registration: "0123456789abcdef", Grant: &grant})
		mu.Lock()
		up = true
		mu.Unlock()
		rep.drainOnce(context.Background())
		mu.Lock()
		if got["registration"] != "0123456789abcdef" || got["grant"] != float64(2) {
			mu.Unlock()
			t.Fatalf("the report delivered from the outbox says %#v", got)
		}
		mu.Unlock()
	}
}

// Thirteenth review of 2026-11-20, P1 and P2: a report is made at the machine door only, where the control plane can
// tell which Edge made it and whether that Edge serves the organization. An Edge with none keeps what it queued until
// it has one. And only an answer about the report settles it — 409, its decision, or 400, a report it cannot read —
// never the door's: a 404 from a control plane whose door is not up yet is tried again.
func TestAReportIsSettledOnlyByAnAnswerAboutIt(t *testing.T) {
	outbox := filepath.Join(t.TempDir(), "outbox.jsonl")
	(&enrolmentCPReporter{url: "https://cp.invalid", outboxPath: outbox}).Report(enrolmentReport{Identity: "laptop", TenantID: "org"})
	if raw, err := os.ReadFile(outbox); err != nil || !strings.Contains(string(raw), "laptop") {
		t.Fatalf("a report an Edge with no machine door could not make was not kept: %v", err)
	}
	for status, settled := range map[int]bool{http.StatusNotFound: false, http.StatusForbidden: false,
		http.StatusServiceUnavailable: false, http.StatusConflict: true, http.StatusBadRequest: true} {
		cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		outbox := filepath.Join(t.TempDir(), "outbox.jsonl")
		rep := &enrolmentCPReporter{url: cp.URL, machineURL: cp.URL + "/enrolment-report", machineClient: cp.Client(), outboxPath: outbox}
		rep.Report(enrolmentReport{Identity: "laptop", TenantID: "org"})
		_, err := os.Stat(outbox)
		if kept := err == nil; kept == settled {
			t.Errorf("a report answered %d: kept=%v, want settled=%v", status, kept, settled)
		}
		cp.Close()
	}
}

// Thirteenth review, P1: an Edge that could not report what it enrols does not enrol.
func TestAnEdgeWithNoMachineDoorDoesNotEnrol(t *testing.T) {
	cp := enrolledinventory.NewLedger()
	for _, id := range []string{"laptop", "phone"} {
		if _, err := cp.EnrollGroupForTenant(id, "org", "org", "", "", "t", false); err != nil {
			t.Fatal(err)
		}
	}
	edge := func(claims enrolledinventory.IdentityClaimer) *enrolledinventory.Ledger {
		l := enrolledinventory.NewLedger()
		l.FollowsAControlPlane()
		if err := l.MergeAuthoritative(cp.ForTheBundle(), "t"); err != nil {
			t.Fatal(err)
		}
		l.SetIdentityClaimer(claims)
		return l
	}
	if _, _, err := edge(claimsAlwaysTaken{}).EnrollDeviceForTenantWithMachine("phone", "org", "", "", "t", "machine-2"); err != nil {
		t.Fatalf("the premise: an Edge whose claims are taken enrols: %v", err)
	}
	if _, _, err := edge(claimsRefusedWithoutAMachineDoor{claimsAlwaysTaken{}}).EnrollDeviceForTenantWithMachine("laptop", "org", "", "", "t", "machine-1"); !errors.Is(err, errNoMachineDoor) {
		t.Fatalf("an Edge with no machine door enrolled a device it could not report: %v", err)
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "if enrolmentCPReport.hasMachineDoor() {\n\t\t\t\tenrolledLedger.SetIdentityClaimer(remote)") {
		t.Fatal("the start does not refuse the claim of an Edge with no machine door")
	}
}

// claimsAlwaysTaken is a control plane that takes every claim.
type claimsAlwaysTaken struct{}

func (claimsAlwaysTaken) ClaimIdentity(_ context.Context, _, _, registration string, _ int) (bool, string, error) {
	return true, registration, nil
}
func (claimsAlwaysTaken) ReleaseIdentity(context.Context, string, string, string, int) error {
	return nil
}
func (claimsAlwaysTaken) BackfillClaims(context.Context, []enrolledinventory.IdentityClaim) (int, error) {
	return 0, nil
}
