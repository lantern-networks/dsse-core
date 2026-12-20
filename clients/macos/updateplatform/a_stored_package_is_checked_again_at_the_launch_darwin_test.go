//go:build darwin

package updateplatform

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// launchWatch is the real Platform — RestoreMaterialFor and ExecuteRollback as shipped — around a stand-in for root
// and for the installer (launchFixture). It disarms before a rollback, so a rollback that went as far as taking
// steering down would be seen, and onDisarm runs after the shared rollback has recorded the attempt and before
// ExecuteRollback.
type launchWatch struct {
	*Platform
	running         string
	disarms, rearms int
	onDisarm        func()
}

func (w *launchWatch) RunningVersion() (string, error) { return w.running, nil }
func (w *launchWatch) DisarmBeforeUpdate() bool        { return true }
func (w *launchWatch) Rearm() error                    { w.rearms++; return nil }
func (w *launchWatch) Disarm() error {
	w.disarms++
	if w.onDisarm != nil {
		w.onDisarm()
	}
	return nil
}

// launchFixture grants the real ExecuteRollback root and records, in order, every question put to pkgutil and spctl
// and every installer launch. When signed is nil the real tools answer; otherwise a package whose bytes are signed
// reads as this product's notarized release and any other file as one pkgutil cannot open.
func launchFixture(t *testing.T, signed []byte) *[]string {
	t.Helper()
	events := []string{}
	prevUID, prevStart := processUID, startInstaller
	t.Cleanup(func() { processUID, startInstaller = prevUID, prevStart })
	processUID = func() int { return 0 }
	startInstaller = func(cmd *exec.Cmd) error {
		events = append(events, strings.Join(cmd.Args, " "))
		return nil
	}
	if signed != nil {
		t.Cleanup(SetPublisherToolForTest(func(name string, args ...string) (string, error) {
			tool, pkg := filepath.Base(name), args[len(args)-1]
			events = append(events, tool)
			if b, err := os.ReadFile(pkg); err != nil || !bytes.Equal(b, signed) {
				return "Could not open package: " + pkg, errors.New("exit status 1")
			}
			if tool == "spctl" {
				return realSpctl, nil
			}
			return realPkgutil, nil
		}))
	}
	return &events
}

// A Mac whose configuration names a valid publisher and whose stored package for the version it updated from is
// not a release that publisher signed: the real pkgutil and spctl refuse it in RestoreMaterialFor, so the dry run
// and the real run refuse with that reason, the journal is not written (the running version is not refused),
// nothing is disarmed, no authorisation is written and nothing is launched.
//
// When the stored package is that publisher's release, the same judgement passes before anything is recorded and is
// asked again by ExecuteRollback immediately before the launch: exactly one launch. And a package replaced between
// the two is refused at the launch.
func TestAStoredPackageIsCheckedAgainAtTheLaunch(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(SetDataRootForTest(dir))
	const from, running = "0.5.1", "0.5.2"
	genuine := []byte("a notarized release from this publisher")
	pkg, err := DefaultRollbackStore().Path(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pkg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkg, genuine, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(AcceptsIntentMarker(pkg), []byte(IntentSchema), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "agent_config.json")
	if err := os.WriteFile(configPath, []byte(`{"update_publisher_team_id":"`+realTeam+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(dir, "journal.json")
	j := &agentupdate.Journal{}
	j.Begin(running, from, time.Now().Add(-time.Hour))
	j.RecordSuccess(time.Now().Add(-50 * time.Minute))
	if err := j.Save(journalPath); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	roll := func(t *testing.T, p agentupdate.Platform, dryRun bool) (agentupdate.Outcome, int) {
		t.Helper()
		jj, err := agentupdate.LoadJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		saves := 0
		out, err := agentupdate.Rollback(jj, agentupdate.RollbackRequest{}, agentupdate.Config{Platform: agentupdate.PlatformDarwin,
			Arch: CurrentArch(), DryRun: dryRun}, p, func(x *agentupdate.Journal) error {
			saves++
			return x.Save(journalPath)
		}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return out, saves
	}
	// Each case starts from the completed update, with no authorisation and the stored release in place.
	fresh := func(t *testing.T) {
		t.Helper()
		if err := os.WriteFile(journalPath, saved, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pkg, genuine, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(IntentPath()); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	noAuthorisation := func(t *testing.T, when string) {
		t.Helper()
		if _, err := os.Stat(IntentPath()); !os.IsNotExist(err) {
			t.Fatalf("%s: a downgrade authorisation was written (%v)", when, err)
		}
	}

	t.Run("the real tools cannot confirm the signature", func(t *testing.T) {
		fresh(t)
		events := launchFixture(t, nil)
		w := &launchWatch{Platform: &Platform{ConfigPath: configPath}, running: running}
		_, why := w.RestoreMaterialFor(from)
		if why == nil || !errors.Is(why, ErrPublisherUntrusted) || !strings.Contains(why.Error(), "pkgutil") {
			t.Fatalf("a stored package whose signature cannot be confirmed was offered: %v", why)
		}
		dry, drySaves := roll(t, w, true)
		real, realSaves := roll(t, w, false)
		for _, out := range []agentupdate.Outcome{dry, real} {
			if out.Action != agentupdate.ActionRefused || !strings.Contains(out.Reason, why.Error()) {
				t.Fatalf("the rollback answered %s %q; want it refused for %q", out.Action, out.Reason, why)
			}
		}
		if dry.Reason != real.Reason {
			t.Fatalf("the dry run and the real run give different reasons:\n%s\n%s", dry.Reason, real.Reason)
		}
		if drySaves+realSaves != 0 || w.disarms != 0 || w.rearms != 0 || len(*events) != 0 {
			t.Fatalf("journal written %d times, disarmed %d, rearmed %d, launches %v; want none",
				drySaves+realSaves, w.disarms, w.rearms, *events)
		}
		after, err := os.ReadFile(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, saved) {
			t.Fatalf("the journal changed:\n%s\nwas\n%s", after, saved)
		}
		noAuthorisation(t, "refused")
	})

	t.Run("a release from this publisher is checked again at the launch and launched once", func(t *testing.T) {
		fresh(t)
		events := launchFixture(t, genuine)
		w := &launchWatch{Platform: &Platform{ConfigPath: configPath}, running: running}
		if note, err := VerifyPublisherFromConfig(configPath, pkg); err != nil || !strings.HasPrefix(note, "publisher verified") {
			t.Fatalf("the stored package does not pass the publisher check: %q %v", note, err)
		}
		*events = nil
		out, saves := roll(t, w, false)
		if out.Action != agentupdate.ActionRollingBack || saves == 0 {
			t.Fatalf("the rollback answered %s %q (saved %d)", out.Action, out.Reason, saves)
		}
		// One check before the shared rollback records anything, one immediately before the launch, one launch.
		want := []string{"pkgutil", "spctl", "pkgutil", "spctl", "/usr/sbin/installer -pkg " + pkg + " -target /"}
		if !reflect.DeepEqual(*events, want) {
			t.Fatalf("the signature checks and the launch ran as %v; want %v", *events, want)
		}
		in, err := ReadIntent(IntentPath())
		if err != nil || in.ToVersion != from {
			t.Fatalf("the downgrade authorisation for %s: %+v %v", from, in, err)
		}
	})

	t.Run("a package replaced after the rollback was recorded is refused at the launch", func(t *testing.T) {
		fresh(t)
		events := launchFixture(t, genuine)
		w := &launchWatch{Platform: &Platform{ConfigPath: configPath}, running: running, onDisarm: func() {
			if err := os.WriteFile(pkg, []byte("bytes put in place of the release"), 0o600); err != nil {
				t.Fatal(err)
			}
		}}
		out, _ := roll(t, w, false)
		if out.Action != agentupdate.ActionRefused || !strings.Contains(out.Reason, "refusing to roll back to "+from) ||
			!strings.Contains(out.Reason, ErrPublisherUntrusted.Error()) {
			t.Fatalf("a replaced package answered %s %q; want it refused at the launch", out.Action, out.Reason)
		}
		want := []string{"pkgutil", "spctl", "pkgutil"}
		if !reflect.DeepEqual(*events, want) || w.rearms != 1 {
			t.Fatalf("the checks and launches ran as %v (rearmed %d); want %v and steering put back", *events, w.rearms, want)
		}
		noAuthorisation(t, "replaced")
	})
}
