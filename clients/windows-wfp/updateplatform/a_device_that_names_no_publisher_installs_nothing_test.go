package updateplatform

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// namingPlatform is the tick's stand-in platform, saying who this device requires to have built a package.
type namingPlatform struct {
	*fakePlatform
	publisher string
}

func (p *namingPlatform) RequiredPublisher() PublisherRequirement {
	return ParsePublisherRequirement(p.publisher)
}

// A Windows device whose updater names no --update-publisher, or one it cannot use, used to install on the strength
// of the manifest signature alone. It now installs nothing (0.5.2): it says why to the fleet view once per release,
// before anything is staged or attempted, and counts nothing against the release.
func TestADeviceThatNamesNoPublisherInstallsNothing(t *testing.T) {
	for _, publisher := range []string{"", "   ", "subject:", "thumbprint:", "thumbprint:not-a-hash",
		"Lantern Networks, Inc.", "publisher:Lantern", "signed:dsse-agent.msi"} {
		t.Run(publisher, func(t *testing.T) {
			stagedInto(t)
			now := time.Now().UTC()
			body := []byte("installer payload")
			var fetched atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetched.Add(1)
				_, _ = w.Write(body)
			}))
			defer srv.Close()
			m := tickManifest(t, body, srv.URL)

			j := agentupdate.NewJournal()
			fake := &fakePlatform{running: "0.1.0", disarmFirst: true}
			deps := TickDeps{
				Source:   fakeSource{m: m},
				Platform: &namingPlatform{fakePlatform: fake, publisher: publisher},
				Config: agentupdate.Config{Platform: agentupdate.PlatformWindows, Arch: agentupdate.ArchAMD64,
					MaxAttempts: 3, Window: agentupdate.MaintenanceWindow{LocalStart: "00:00", LocalEnd: "00:00"}},
				JournalPath: filepath.Join(t.TempDir(), "journal.json"),
				HTTP:        srv.Client(),
				Load:        func(string) (*agentupdate.Journal, error) { return j, nil },
				Save:        func(*agentupdate.Journal, string) error { return nil },
			}
			total := 0
			for i := 0; i < 3; i++ {
				res, err := Tick(context.Background(), deps, now.Add(time.Duration(i)*30*time.Minute))
				if err != nil {
					t.Fatalf("pass %d: %v", i, err)
				}
				if res.Outcome.Action != agentupdate.ActionRefused ||
					!strings.Contains(res.Outcome.Reason, "NOT installing "+m.Version) ||
					!strings.Contains(strings.ToLower(res.Outcome.Reason), "reinstall") {
					t.Fatalf("pass %d: outcome = %s %q, want the no-publisher refusal naming the release and "+
						"what to do", i, res.Outcome.Action, res.Outcome.Reason)
				}
				for _, r := range res.Reports {
					if r.Status == agentupdate.ReportRefused && r.TargetVersion != m.Version {
						t.Fatalf("the refusal names %q, not the release offered (%s)", r.TargetVersion, m.Version)
					}
				}
				total += refusals(res.Reports)
			}
			if total != 1 {
				t.Fatalf("refused reports over three passes = %d, want exactly 1", total)
			}
			if len(fake.executed) != 0 {
				t.Fatalf("the platform was asked to act (%v) on a device that names no usable publisher", fake.executed)
			}
			if n := fetched.Load(); n != 0 {
				t.Fatalf("the package was fetched %d time(s) for a device that will not install it", n)
			}
			if j.Failures[m.Version] > 0 || j.TargetVersion == m.Version {
				t.Fatalf("the refusal was taken for an attempt at the release: failures=%d target=%q",
					j.Failures[m.Version], j.TargetVersion)
			}
		})
	}
}

// A device that names its publisher goes on exactly as before: staged, attempted, nothing said about a publisher.
func TestADeviceThatNamesItsPublisherStillUpdates(t *testing.T) {
	for _, publisher := range []string{"subject:Lantern Networks, Inc.", "thumbprint:" + strings.Repeat("ab", 32)} {
		t.Run(publisher, func(t *testing.T) {
			stagedInto(t)
			now := time.Now().UTC()
			body := []byte("installer payload")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
			defer srv.Close()
			m := tickManifest(t, body, srv.URL)

			j := agentupdate.NewJournal()
			fake := &fakePlatform{running: "0.1.0"}
			deps := TickDeps{
				Source:   fakeSource{m: m},
				Platform: &namingPlatform{fakePlatform: fake, publisher: publisher},
				Config: agentupdate.Config{Platform: agentupdate.PlatformWindows, Arch: agentupdate.ArchAMD64,
					MaxAttempts: 3, Window: agentupdate.MaintenanceWindow{LocalStart: "00:00", LocalEnd: "00:00"}},
				JournalPath: filepath.Join(t.TempDir(), "journal.json"),
				HTTP:        srv.Client(),
				Load:        func(string) (*agentupdate.Journal, error) { return j, nil },
				Save:        func(*agentupdate.Journal, string) error { return nil },
			}
			res, err := Tick(context.Background(), deps, now)
			if err != nil {
				t.Fatalf("Tick: %v", err)
			}
			if strings.Contains(res.Outcome.Reason, "publisher") || refusals(res.Reports) != 0 {
				t.Fatalf("a device that names its publisher was refused: %s %q", res.Outcome.Action, res.Outcome.Reason)
			}
			if len(fake.executed) != 1 || fake.executed[0] != m.Version {
				t.Fatalf("executed = %v, want the release attempted as before", fake.executed)
			}
		})
	}
}
