//go:build darwin

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/clients/macos/updateplatform"
)

// signedReleaseTool stands in for pkgutil and spctl: a package whose bytes are signed reads as a notarized
// Developer ID Installer package from team, and any other file as one pkgutil cannot open. It returns the number of
// signature checks that passed — spctl is asked only once pkgutil has accepted the package, and answers accepted.
func signedReleaseTool(t *testing.T, signed []byte, team string) *int {
	t.Helper()
	passed := 0
	t.Cleanup(updateplatform.SetPublisherToolForTest(func(name string, args ...string) (string, error) {
		pkg := args[len(args)-1]
		if b, err := os.ReadFile(pkg); err != nil || !bytes.Equal(b, signed) {
			return "Could not open package: " + pkg, errors.New("exit status 1")
		}
		if filepath.Base(name) == "spctl" {
			passed++
			return pkg + ": accepted\nsource=Notarized Developer ID\norigin=Developer ID Installer: Example (" + team + ")", nil
		}
		return "Package \"" + filepath.Base(pkg) + "\":\n   Status: signed by a developer certificate issued by Apple for " +
			"distribution\n   Notarization: trusted by the Apple notary service\n   Certificate Chain:\n    1. Developer " +
			"ID Installer: Example (" + team + ")\n", nil
	}))
	return &passed
}

// A Mac whose configuration names a valid publisher holds the package for the version it updated from, and the
// real pkgutil cannot confirm who signed it. --status, the dry run and the real run refuse it with one reason; the
// journal is not saved, the running version is not refused, nothing is taken down and nothing is launched.
// When the stored package is a release from that publisher, all three pass the signature check, and the real run
// records the rollback and launches once.
func TestAStoredPackageTheMacCannotVerifyIsNeverOffered(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(updateplatform.SetDataRootForTest(dir))
	const from, running, team = "0.5.1", "0.5.2", "M4U8GSBL6C"
	stored := []byte("a stored installer package")
	pkg, err := updateplatform.DefaultRollbackStore().Path(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pkg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkg, stored, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updateplatform.AcceptsIntentMarker(pkg), []byte(updateplatform.IntentSchema), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "agent_config.json")
	if err := os.WriteFile(configPath, []byte(`{"update_publisher_team_id":"`+team+`"}`), 0o600); err != nil {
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
	roll := func(p agentupdate.Platform, dryRun bool) (agentupdate.Outcome, int) {
		t.Helper()
		jj, err := agentupdate.LoadJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		saves := 0
		out, err := agentupdate.Rollback(jj, agentupdate.RollbackRequest{}, agentupdate.Config{Platform: agentupdate.PlatformDarwin,
			Arch: updateplatform.CurrentArch(), DryRun: dryRun}, p, func(x *agentupdate.Journal) error {
			saves++
			return x.Save(journalPath)
		}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return out, saves
	}
	refused := func() bool {
		t.Helper()
		jj, err := agentupdate.LoadJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		poisoned, _ := jj.IsPoisoned(running)
		return poisoned
	}

	// The real pkgutil and spctl, asked about bytes that are not a signed archive.
	platform := &updateplatform.Platform{ConfigPath: configPath}
	_, why := platform.RestoreMaterialFor(from)
	if why == nil || !errors.Is(why, updateplatform.ErrPublisherUntrusted) || !strings.Contains(why.Error(), "pkgutil") {
		t.Fatalf("the platform offers a stored package whose signature cannot be confirmed: %v", why)
	}
	u := &updater{platform: platform, configPath: configPath}
	status := u.describeRollback(j)
	if !strings.HasPrefix(status, "★ NOTHING") || !strings.Contains(status, why.Error()) {
		t.Fatalf("--status says %q; want that it cannot, for %q", status, why)
	}
	counter := &rollbackCounter{Platform: platform, running: running}
	dry, drySaves := roll(counter, true)
	real, realSaves := roll(counter, false)
	for _, out := range []agentupdate.Outcome{dry, real} {
		if out.Action != agentupdate.ActionRefused || !strings.Contains(out.Reason, why.Error()) {
			t.Fatalf("the rollback answered %s %q; want it refused for %q", out.Action, out.Reason, why)
		}
	}
	if dry.Reason != real.Reason {
		t.Fatalf("the dry run and the real run give different reasons:\n%s\n%s", dry.Reason, real.Reason)
	}
	if drySaves+realSaves != 0 || refused() || counter.disarmed != 0 || counter.launched != 0 {
		t.Fatalf("journal written %d times, running version refused %t, disarmed %d, launched %d; want none",
			drySaves+realSaves, refused(), counter.disarmed, counter.launched)
	}
	if after, err := os.ReadFile(journalPath); err != nil || !bytes.Equal(after, saved) {
		t.Fatalf("the journal changed (%v):\n%s\nwas\n%s", err, after, saved)
	}

	// The stored package is a release from this publisher: each path passes the signature check.
	passed := signedReleaseTool(t, stored, team)
	if note, err := updateplatform.VerifyPublisherFromConfig(configPath, pkg); err != nil || !strings.HasPrefix(note, "publisher verified") {
		t.Fatalf("the stored package does not pass the publisher check: %q %v", note, err)
	}
	*passed = 0
	if s := u.describeRollback(j); !strings.HasPrefix(s, "install "+from) || *passed != 1 {
		t.Fatalf("--status says %q after %d passed signature check(s); want that it would install %s, checked once", s, *passed, from)
	}
	if out, _ := roll(counter, true); out.Action != agentupdate.ActionWouldRollBack || *passed != 2 {
		t.Fatalf("the dry run answered %s %q after %d passed signature check(s)", out.Action, out.Reason, *passed)
	}
	out, saves := roll(counter, false)
	if out.Action != agentupdate.ActionRollingBack || counter.launched != 1 || saves == 0 || !refused() || *passed != 3 {
		t.Fatalf("the rollback answered %s %q (launched %d, saved %d, running version refused %t, %d passed signature check(s))",
			out.Action, out.Reason, counter.launched, saves, refused(), *passed)
	}
}
