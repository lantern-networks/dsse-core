//go:build windows

package updateplatform

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// rollbackCounter is the real Platform's judgement of what can be restored, with the steps that change this
// machine counted instead of performed.
type rollbackCounter struct {
	*Platform
	disarms, rearms, launches int
}

func (c *rollbackCounter) RunningVersion() (string, error) { return "0.5.2", nil }
func (c *rollbackCounter) DisarmBeforeUpdate() bool        { return true } // the fail-open endpoint
func (c *rollbackCounter) Disarm() error                   { c.disarms++; return nil }
func (c *rollbackCounter) Rearm() error                    { c.rearms++; return nil }

// ExecuteRollback asks the same judgement the real one asks immediately before msiexec, and counts a launch only
// when it passes; msiexec itself is not run.
func (c *rollbackCounter) ExecuteRollback(pkg, toVersion string) error {
	if err := c.Platform.checkRestorePackage(pkg, toVersion); err != nil {
		return err
	}
	c.launches++
	return nil
}

func completedUpdateJournal(now time.Time) *agentupdate.Journal {
	j := agentupdate.NewJournal()
	j.Begin("0.5.2", "0.5.1", now.Add(-2*time.Hour))
	j.Enter(agentupdate.PhaseCompleted, now.Add(-time.Hour))
	j.MarkOutcomeReported()
	return j
}

func journalJSON(t *testing.T, j *agentupdate.Journal) string {
	t.Helper()
	b, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A rollback on a device that names no usable publisher is refused by the same judgement in --status, in a dry
// run and in a real run, before the version being left is refused, before steering is taken down and before an
// installer is launched. Once the publisher is named, the same stored package is used.
func TestARollbackWithoutAUsablePublisherChangesNothing(t *testing.T) {
	now := time.Now().UTC()
	for _, publisher := range []string{"", "thumbprint:not-a-hash", "Lantern Networks, Inc."} {
		t.Run(publisher, func(t *testing.T) {
			store, held := storedPackage(t, "0.5.1", "")
			signedAs(t, lanternSig(strings.Repeat("ab", 32)))
			p := &rollbackCounter{Platform: &Platform{Store: store, FailOpen: true,
				Publisher: ParsePublisherRequirement(publisher)}}
			j := completedUpdateJournal(now)
			before := journalJSON(t, j)
			req := agentupdate.RollbackRequest{LeavingVersion: "0.5.2"}
			cfg := agentupdate.Config{Platform: agentupdate.PlatformWindows, Arch: agentupdate.ArchAMD64}
			saves := 0
			save := func(*agentupdate.Journal) error { saves++; return nil }

			// --status asks this.
			_, serr := p.RestoreMaterialFor("0.5.1")
			if serr == nil {
				t.Fatal("--status would say the stored package can be installed by a device that names no usable publisher")
			}
			want := serr.Error()

			dryCfg := cfg
			dryCfg.DryRun = true
			dry, err := agentupdate.Rollback(j, req, dryCfg, p, save, now)
			if err != nil || dry.Action != agentupdate.ActionRefused || !strings.Contains(dry.Reason, want) {
				t.Fatalf("dry run = %s %q (%v), want the refusal --status gives (%q)", dry.Action, dry.Reason, err, want)
			}
			real, err := agentupdate.Rollback(j, req, cfg, p, save, now)
			if err != nil || real.Action != agentupdate.ActionRefused || !strings.Contains(real.Reason, want) {
				t.Fatalf("real run = %s %q (%v), want the refusal --status gives (%q)", real.Action, real.Reason, err, want)
			}
			if p.launches != 0 || p.disarms != 0 || p.rearms != 0 {
				t.Fatalf("launches=%d disarms=%d rearms=%d, want none", p.launches, p.disarms, p.rearms)
			}
			if after := journalJSON(t, j); after != before || saves != 0 {
				t.Fatalf("the journal changed (saves=%d):\nbefore %s\nafter  %s", saves, before, after)
			}

			// Named, the same package is used.
			p.Publisher = ParsePublisherRequirement("subject:Lantern Networks, Inc.")
			if got, err := p.RestoreMaterialFor("0.5.1"); err != nil || got != held {
				t.Fatalf("after the publisher is named: %q %v, want %q", got, err, held)
			}
			if out, err := agentupdate.Rollback(j, req, cfg, p, save, now); err != nil || p.launches != 1 {
				t.Fatalf("after the publisher is named the rollback did not launch: %s %q %v (launches=%d)",
					out.Action, out.Reason, err, p.launches)
			}
		})
	}
}
