package agentupdate

import (
	"strings"
	"testing"
	"time"
)

// failingInstallerPasses runs passes 30 minutes apart against an installer that is handed over and never lands:
// Execute returns nil (the hand-over is detached) and the device keeps running what it ran before.
func failingInstallerPasses(t *testing.T, p *fakePlatform, j *Journal, n int) []Outcome {
	t.Helper()
	var outs []Outcome
	for i := 0; i < n; i++ {
		out, err := Run(j, goodManifest(), runCfg(), p, func(*Journal) error { return nil }, jNow.Add(time.Duration(i)*30*time.Minute))
		if err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
		outs = append(outs, out)
	}
	return outs
}

// An installer that ran and did not land counts against the version, and the third one poisons it — instead of
// the device installing the same broken release again every interval, forever.
func TestAnInstallerThatRanAndDidNotLandIsCountedAndPoisons(t *testing.T) {
	p := readyPlatform()
	p.disarmWant = false
	j := NewJournal()
	outs := failingInstallerPasses(t, p, j, 7)
	v := goodManifest().Version
	if poisoned, why := j.IsPoisoned(v); !poisoned || !strings.HasPrefix(why, poisonedByFailuresPrefix) {
		t.Fatalf("poisoned=%v why=%q after three installers that did not land", poisoned, why)
	}
	if n := strings.Count(strings.Join(p.calls, ","), "execute"); n != 3 {
		t.Fatalf("execute ran %d times, want 3 and then no more", n)
	}
	if last := outs[len(outs)-1]; last.Action != ActionRefused || !strings.Contains(last.Reason, poisonedRefusalMarker) {
		t.Fatalf("after poisoning: action=%s reason=%q", last.Action, last.Reason)
	}
	if !strings.Contains(outs[1].Reason, "Counted against") {
		t.Fatalf("the first did-not-land pass does not say it was counted: %q", outs[1].Reason)
	}
	// And it is one an administrator can try again.
	if !RefusalCanBeRetried(outs[len(outs)-1].Reason) {
		t.Fatalf("a version poisoned this way must offer the retry: %q", outs[len(outs)-1].Reason)
	}
	if changed, _ := j.HonourRetry(PlanRetry{Version: v, RequestedAt: jNow.Add(4 * time.Hour).Format(time.RFC3339)}, v, jNow.Add(4*time.Hour)); !changed {
		t.Fatal("the retry did not clear a version poisoned by installers that did not land")
	}
}

// What is NOT counted: an interruption before the installer had the package, a rollback, a dead agent, and a
// device that someone else moved to a third version.
func TestOnlyAnInstallerThatRanAndLeftTheDeviceWhereItWasIsCounted(t *testing.T) {
	v := goodManifest().Version
	interruptedAt := func(ph Phase, kind string) *Journal {
		j := NewJournal()
		j.Begin(v, "0.1.0", jNow.Add(-time.Hour))
		j.AttemptKind = kind
		j.Enter(ph, jNow.Add(-time.Hour))
		return j
	}
	cases := []struct {
		name    string
		j       *Journal
		running string
		err     error
	}{
		{"before the installer", interruptedAt(PhaseDisarmed, ""), "0.1.0", nil},
		{"a rollback", interruptedAt(PhaseExecuting, KindRollback), "0.1.0", nil},
		{"a dead agent", interruptedAt(PhaseExecuting, ""), "", ErrAgentNotRunning},
		{"a third version", interruptedAt(PhaseExecuting, ""), "0.1.5", nil},
		{"it landed", interruptedAt(PhaseExecuting, ""), v, nil},
	}
	for _, c := range cases {
		p := readyPlatform()
		p.running, p.runningErr = c.running, c.err
		if _, err := Run(c.j, goodManifest(), runCfg(), p, func(*Journal) error { return nil }, jNow); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.j.Failures[v] != 0 {
			t.Fatalf("%s: counted (%d)", c.name, c.j.Failures[v])
		}
	}
	// The counted case, for contrast, from the same starting point.
	j := interruptedAt(PhaseExecuting, "")
	if _, err := Run(j, goodManifest(), runCfg(), readyPlatform(), func(*Journal) error { return nil }, jNow); err != nil {
		t.Fatal(err)
	}
	if j.Failures[v] != 1 || j.Phase != PhaseFailed {
		t.Fatalf("failures=%d phase=%s, want 1 and failed", j.Failures[v], j.Phase)
	}
}
