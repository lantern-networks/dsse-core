package updateplatform

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// ★ MEASURED 2026-12-08 (sa.lab051). After 0.5.4 was poisoned the device refused it on every pass and the
// Console kept showing the last failure: the refusal itself reached nobody. It is now reported, once per reason.
func TestARefusalOfAPoisonedVersionReachesTheFleetOnce(t *testing.T) {
	stagedInto(t)
	now := time.Now().UTC()
	body := []byte("installer payload")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	m := tickManifest(t, body, srv.URL)

	j := agentupdate.NewJournal()
	j.Begin(m.Version, "0.1.0", now.Add(-3*time.Hour))
	for i := 0; i < 3; i++ {
		j.RecordFailure("the hold could not be placed", 3, now.Add(-2*time.Hour))
	}
	j.MarkOutcomeReported() // the poisoning failure itself was reported when it happened

	deps := TickDeps{
		Source:      fakeSource{m: m},
		Platform:    &fakePlatform{running: "0.1.0"},
		Config:      agentupdate.Config{Platform: agentupdate.PlatformWindows, Arch: agentupdate.ArchAMD64, MaxAttempts: 3},
		JournalPath: filepath.Join(t.TempDir(), "journal.json"),
		HTTP:        srv.Client(),
		Load:        func(string) (*agentupdate.Journal, error) { return j, nil },
		Save:        func(*agentupdate.Journal, string) error { return nil },
	}
	res, err := Tick(context.Background(), deps, now)
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if res.Outcome.Action != agentupdate.ActionRefused || !strings.Contains(res.Outcome.Reason, "poisoned") {
		t.Fatalf("outcome = %s %q, want the poisoned refusal", res.Outcome.Action, res.Outcome.Reason)
	}
	if n := refusals(res.Reports); n != 1 {
		t.Fatalf("refused reports = %d, want 1: the fleet must hear that this device has stopped trying", n)
	}

	res, err = Tick(context.Background(), deps, now.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if n := refusals(res.Reports); n != 0 {
		t.Fatalf("the same refusal was reported again (%d); once per reason", n)
	}
}

// A launch that changed nothing is retried, and the fleet hears why the device is not updating.
func TestALaunchThatChangedNothingIsReportedAndRetried(t *testing.T) {
	stagedInto(t)
	now := time.Now().UTC()
	body := []byte("installer payload")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	m := tickManifest(t, body, srv.URL)

	j := agentupdate.NewJournal()
	deps := TickDeps{
		Source: fakeSource{m: m},
		Platform: &fakePlatform{running: "0.1.0",
			execErr: agentupdate.NothingChanged(errors.New("the fail-closed hold could not be placed: Access is denied"))},
		Config: agentupdate.Config{Platform: agentupdate.PlatformWindows, Arch: agentupdate.ArchAMD64, MaxAttempts: 3,
			Window: agentupdate.MaintenanceWindow{LocalStart: "00:00", LocalEnd: "00:00"}},
		JournalPath: filepath.Join(t.TempDir(), "journal.json"),
		HTTP:        srv.Client(),
		Load:        func(string) (*agentupdate.Journal, error) { return j, nil },
		Save:        func(*agentupdate.Journal, string) error { return nil },
	}
	total := 0
	for i := 0; i < 5; i++ {
		res, err := Tick(context.Background(), deps, now.Add(time.Duration(i)*30*time.Minute))
		if err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
		if !strings.Contains(res.Outcome.Reason, "NOT counted") {
			t.Fatalf("pass %d: %s %q", i, res.Outcome.Action, res.Outcome.Reason)
		}
		total += refusals(res.Reports)
	}
	if poisoned, _ := j.IsPoisoned(m.Version); poisoned {
		t.Fatal("five launches that changed nothing poisoned the version")
	}
	if total != 1 {
		t.Fatalf("refused reports over five passes = %d, want 1", total)
	}
}

func refusals(rs []agentupdate.Report) int {
	n := 0
	for _, r := range rs {
		if r.Status == agentupdate.ReportRefused {
			n++
		}
	}
	return n
}
