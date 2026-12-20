//go:build darwin

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/clients/macos/updateplatform"
)

// rollbackCounter is the real platform, with the two steps that act on the machine counted instead of taken.
// It disarms before a rollback, so a rollback that went as far as taking steering down would be seen.
type rollbackCounter struct {
	*updateplatform.Platform
	running            string
	disarmed, launched int
}

func (c *rollbackCounter) RunningVersion() (string, error)      { return c.running, nil }
func (c *rollbackCounter) DisarmBeforeUpdate() bool             { return true }
func (c *rollbackCounter) Disarm() error                        { c.disarmed++; return nil }
func (c *rollbackCounter) Rearm() error                         { return nil }
func (c *rollbackCounter) ExecuteRollback(string, string) error { c.launched++; return nil }

// A Mac that holds the package for the version it updated from, and whose configuration names no publisher, names
// one that is not a Team ID, or cannot be read, cannot roll back. --status, the dry run and the real run say so
// with one reason; nothing is taken down or launched, and the journal is as it was: the running version is not
// refused, no attempt is begun, no failure is counted, and the version to go back to is still the one it was.
// Once the configuration names the publisher, the same package is the rollback.
func TestARollbackThatCannotNameAPublisherRecordsNothing(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(updateplatform.SetDataRootForTest(dir))
	const from, running = "0.5.1", "0.5.2"
	pkg, err := updateplatform.DefaultRollbackStore().Path(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pkg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkg, []byte("a stored installer package"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updateplatform.AcceptsIntentMarker(pkg), []byte(updateplatform.IntentSchema), 0o600); err != nil {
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
	configPath := filepath.Join(dir, "agent_config.json")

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

	for _, c := range []struct{ name, config string }{
		{"names no publisher", `{"edge_url":"https://edge.example.invalid"}`},
		{"names one that is not a Team ID", `{"update_publisher_team_id":"not a team"}`},
		{"cannot be read", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_ = os.Remove(configPath)
			if c.config != "" {
				if err := os.WriteFile(configPath, []byte(c.config), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			platform := &updateplatform.Platform{ConfigPath: configPath}
			_, why := platform.RestoreMaterialFor(from)
			if why == nil {
				t.Fatal("the platform says it can roll back on a device that cannot say whose packages it accepts")
			}
			u := &updater{platform: platform, configPath: configPath}
			status := u.describeRollback(j)
			if !strings.HasPrefix(status, "★ NOTHING") || !strings.Contains(status, why.Error()) || strings.HasPrefix(status, "install") {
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
			if counter.disarmed != 0 || counter.launched != 0 || drySaves+realSaves != 0 {
				t.Fatalf("disarmed %d, launched %d, journal written %d times; want none", counter.disarmed, counter.launched, drySaves+realSaves)
			}
			after, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, saved) {
				t.Fatalf("the journal changed:\n%s\nwas\n%s", after, saved)
			}
		})
	}

	// The configuration is put right; the same package — a release from that publisher — is the rollback, each path
	// passes the signature check, and only then is anything recorded.
	if err := os.WriteFile(configPath, []byte(`{"update_publisher_team_id":"M4U8GSBL6C"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	passed := signedReleaseTool(t, []byte("a stored installer package"), "M4U8GSBL6C")
	platform := &updateplatform.Platform{ConfigPath: configPath}
	if got, err := platform.RestoreMaterialFor(from); err != nil || got != pkg || *passed != 1 {
		t.Fatalf("with the publisher named the platform answers %q, %v after %d passed signature check(s); want the "+
			"stored package, checked", got, err, *passed)
	}
	u := &updater{platform: platform, configPath: configPath}
	if status := u.describeRollback(j); !strings.HasPrefix(status, "install "+from) || *passed != 2 {
		t.Fatalf("--status says %q after %d passed signature check(s); want that it would install %s", status, *passed, from)
	}
	counter := &rollbackCounter{Platform: platform, running: running}
	if out, _ := roll(counter, true); out.Action != agentupdate.ActionWouldRollBack || *passed != 3 {
		t.Fatalf("the dry run answered %s %q after %d passed signature check(s)", out.Action, out.Reason, *passed)
	}
	if out, saves := roll(counter, false); out.Action != agentupdate.ActionRollingBack || counter.launched != 1 || saves == 0 || *passed != 4 {
		t.Fatalf("the rollback answered %s %q (launched %d, saved %d, %d passed signature check(s))", out.Action, out.Reason,
			counter.launched, saves, *passed)
	}
}
