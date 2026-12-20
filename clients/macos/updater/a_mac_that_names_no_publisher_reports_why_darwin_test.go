//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// A Mac whose configuration names no update_publisher_team_id installs nothing (0.5.2, decision C15). The pass says
// so to the fleet view, once, before an attempt begins, and counts nothing against the release.
func TestAMacThatNamesNoPublisherReportsWhyItDoesNotUpdate(t *testing.T) {
	u, pkg, offered := notBroughtRig(t)
	bring(t, offered, pkg)
	u.configPath = filepath.Join(filepath.Dir(u.journalPath), "agent_config.json")
	if err := os.WriteFile(u.configPath, []byte(`{"edge_url":"https://edge.example.invalid"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	res := u.pass(t0)
	if res.action != agentupdate.ActionRefused || !strings.Contains(res.reason, "update_publisher_team_id") {
		t.Fatalf("a Mac that names no publisher was not refused with the reason: %+v", res)
	}
	got := refusalsQueued(t, u)
	if len(got) != 1 || !strings.Contains(got[0], offered) || !strings.Contains(got[0], "Reinstall") {
		t.Fatalf("the refusal did not reach the fleet view once, naming the release and what to do: %v", got)
	}
	u.pass(t0.Add(30 * time.Minute))
	if again := refusalsQueued(t, u); len(again) != 1 {
		t.Fatalf("the same refusal was queued again (%d)", len(again))
	}
	j, err := agentupdate.LoadJournal(u.journalPath)
	if err == nil && (j.TargetVersion == offered || j.Failures[offered] > 0) {
		t.Fatalf("the refusal was taken for an attempt at the release: %+v", j)
	}

	// Named, the same Mac goes on to the attempt.
	if err := os.WriteFile(u.configPath, []byte(`{"update_publisher_team_id":"M4U8GSBL6C"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := u.pass(t0.Add(time.Hour)); strings.Contains(res.reason, "update_publisher_team_id") {
		t.Fatalf("a Mac that names its publisher was still refused for naming none: %+v", res)
	}
}
