package agentupdate

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A launch that the platform shows changed nothing is retried for as long as it takes, and never poisons the
// version (measured 2026-12-08: three such refusals poisoned a good release, and the device refused it for good).
func TestAFailureThatChangedNothingIsRetriedAndNeverPoisons(t *testing.T) {
	p := readyPlatform()
	p.disarmWant = false // the fail-closed path: steering is never taken down by the updater
	p.execErr = NothingChanged(errors.New("the fail-closed hold could not be placed before the installer: Access is denied"))
	j := NewJournal()
	save := func(*Journal) error { return nil }

	for i := 0; i < 10; i++ {
		out, err := Run(j, goodManifest(), runCfg(), p, save, jNow.Add(time.Duration(i)*30*time.Minute))
		if err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
		if out.Action != ActionRefused || !strings.Contains(out.Reason, "NOT counted") {
			t.Fatalf("pass %d: action=%s reason=%q, want a refusal that says it is not counted", i, out.Action, out.Reason)
		}
		if poisoned, _ := j.IsPoisoned(goodManifest().Version); poisoned {
			t.Fatalf("pass %d: a failure that changed nothing poisoned the version", i)
		}
		if j.Failures[goodManifest().Version] != 0 {
			t.Fatalf("pass %d: failures=%d, want 0", i, j.Failures[goodManifest().Version])
		}
		if interrupted, ph := j.Interrupted(); interrupted {
			t.Fatalf("pass %d: the journal was left in %q, which the next pass would call an interrupted install", i, ph)
		}
		if j.OwesOutcomeReport() {
			t.Fatalf("pass %d: a retry is not a terminal outcome", i)
		}
	}
	if n := strings.Count(strings.Join(p.calls, ","), "execute"); n != 10 {
		t.Fatalf("execute was tried %d times in 10 passes, want every pass", n)
	}
}

// Only the platform's statement counts. An ordinary launch failure is still counted, and three still poison.
func TestAnUnmarkedLaunchFailureIsStillCounted(t *testing.T) {
	p := readyPlatform()
	p.disarmWant = false
	p.execErr = errors.New("launch installer: file not found")
	j := NewJournal()
	save := func(*Journal) error { return nil }
	for i := 0; i < 3; i++ {
		if _, err := Run(j, goodManifest(), runCfg(), p, save, jNow.Add(time.Duration(i)*30*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if poisoned, _ := j.IsPoisoned(goodManifest().Version); !poisoned {
		t.Fatal("three unmarked launch failures must still poison the version")
	}
}

// Steering taken down by the updater is a change, whatever the platform says about the launch.
func TestAMarkedFailureAfterADisarmIsStillCounted(t *testing.T) {
	p := readyPlatform() // disarmWant: true
	p.execErr = NothingChanged(errors.New("the hold could not be placed"))
	j := NewJournal()
	if _, err := Run(j, goodManifest(), runCfg(), p, func(*Journal) error { return nil }, jNow); err != nil {
		t.Fatal(err)
	}
	if j.Failures[goodManifest().Version] != 1 {
		t.Fatalf("failures=%d, want 1: steering was taken down, so this attempt changed the endpoint", j.Failures[goodManifest().Version])
	}
}

func TestNothingChangedSurvivesWrapping(t *testing.T) {
	base := errors.New("x")
	if !LeftNothingChanged(errors.Join(errors.New("context"), NothingChanged(base))) {
		t.Fatal("the mark must be found through wrapping")
	}
	if LeftNothingChanged(base) || NothingChanged(nil) != nil {
		t.Fatal("unmarked errors are not marked, and nil stays nil")
	}
}
