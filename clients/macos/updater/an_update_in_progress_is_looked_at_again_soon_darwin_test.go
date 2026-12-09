package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// After the Mac updated itself, the new updater's first pass finds the attempt in progress; the next pass, which
// closes and reports it, comes within a minute rather than one interval later (2026-12-09 lab).
func TestAnUpdateInProgressIsLookedAtAgainSoon(t *testing.T) {
	if got := nextPassAfter(result{action: agentupdate.ActionInProgress}, 30*time.Minute); got != inProgressRecheck {
		t.Fatalf("an attempt in progress waits %s for its next look", got)
	}
	for _, action := range []string{"idle", "waiting", agentupdate.ActionRefused, "stage_failed", "executing"} {
		if got := nextPassAfter(result{action: action}, 30*time.Minute); got != 30*time.Minute {
			t.Fatalf("%s waits %s, not the interval", action, got)
		}
	}
	if got := nextPassAfter(result{action: agentupdate.ActionInProgress}, 10*time.Second); got != 10*time.Second {
		t.Fatalf("a shorter interval was lengthened to %s", got)
	}
}

// The loop itself waits what nextPassAfter says — the helper being right is not the daemon doing it.
func TestTheLoopWaitsWhatThePassAsksFor(t *testing.T) {
	raw, err := os.ReadFile("main_darwin.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	i := strings.Index(src, "func (u *updater) run(interval time.Duration) {")
	j := strings.Index(src[i:], "\n}\n")
	if i < 0 || j < 0 {
		t.Fatal("the updater's loop was not found")
	}
	loop := src[i : i+j]
	if !strings.Contains(loop, "time.Sleep(nextPassAfter(") || strings.Contains(loop, "time.Sleep(interval)") {
		t.Fatal("the loop does not wait what the pass asks for")
	}
}
