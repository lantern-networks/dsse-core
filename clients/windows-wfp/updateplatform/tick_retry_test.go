package updateplatform

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// An administrator's retry in the plan clears, in one pass, a version this device poisoned by its own failures —
// asserted on the journal ON DISK, since that is what the next pass and the next process read.
func TestARetryInThePlanClearsThePoisonInOnePass(t *testing.T) {
	stagedInto(t)
	now := time.Now().UTC()
	body := []byte("installer payload")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	m := tickManifest(t, body, srv.URL)

	path := filepath.Join(t.TempDir(), "journal.json")
	j := agentupdate.NewJournal()
	j.Begin(m.Version, "0.1.0", now.Add(-3*time.Hour))
	for i := 0; i < 3; i++ {
		j.RecordFailure("execute failed: the hold could not be placed", 3, now.Add(-2*time.Hour))
	}
	j.MarkOutcomeReported()
	if err := j.Save(path); err != nil {
		t.Fatal(err)
	}

	fp := &fakePlatform{running: "0.1.0"}
	_, err := Tick(context.Background(), TickDeps{
		Source:   fakeSource{m: m},
		Platform: fp,
		// A window outside "now", so the retried attempt waits instead of installing: this test is about the
		// poison being cleared, and the fake would otherwise record an execute.
		Config: agentupdate.Config{Platform: agentupdate.PlatformWindows, Arch: agentupdate.ArchAMD64, MaxAttempts: 3,
			Window: agentupdate.MaintenanceWindow{LocalStart: now.Add(2 * time.Hour).Format("15:04"),
				LocalEnd: now.Add(3 * time.Hour).Format("15:04")}},
		JournalPath: path,
		HTTP:        srv.Client(),
		Load:        agentupdate.LoadJournal,
		Save:        func(jj *agentupdate.Journal, p string) error { return jj.Save(p) },
		ResolveRollout: func(agentupdate.Manifest) agentupdate.Rollout {
			return agentupdate.Rollout{PlanGeneratedAt: now.Add(-time.Minute),
				Retry: &agentupdate.PlanRetry{Version: m.Version, RequestedAt: now.Add(-time.Minute).Format(time.RFC3339)}}
		},
	}, now)
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	onDisk, err := agentupdate.LoadJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if poisoned, why := onDisk.IsPoisoned(m.Version); poisoned {
		t.Fatalf("the plan's retry did not clear the poison on disk: %s", why)
	}
	if onDisk.Failures[m.Version] != 0 {
		t.Fatalf("failures on disk = %d, want 0", onDisk.Failures[m.Version])
	}
}
