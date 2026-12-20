//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/updateplatform"
)

// launchCounter is the updater's real platform with the steps that change this machine counted, not performed.
type launchCounter struct {
	*updateplatform.Platform
	launches int
}

func (c *launchCounter) RunningVersion() (string, error) { return "0.5.2", nil }
func (c *launchCounter) DisarmBeforeUpdate() bool        { return false }
func (c *launchCounter) Rearm() error                    { return nil }
func (c *launchCounter) ExecuteRollback(string, string) error {
	c.launches++
	return nil
}

// The documented rollback is `dsse-updater.exe --rollback --rollback-to <version>` run by an administrator, with no
// --update-publisher on that command line. It uses the publisher the DsseUpdater service was installed with,
// including an organisation name with spaces and a comma, and a stored package is launched only then. A service
// that names none, names one that cannot be used, cannot be read, or differs from a value typed by hand launches
// nothing.
//
// A launch needs a stored package that really satisfies the publisher (0.5.2 R7-5 checks its signature before
// anything is recorded), so the cases that launch use a signed release MSI named by DSSE_TEST_SIGNED_MSI, signed
// by DSSE_TEST_SIGNED_MSI_ORG, and are skipped without one. The cases that launch nothing always run.
func TestAHandRunRollbackUsesTheInstalledPublisher(t *testing.T) {
	signedMSI, org := os.Getenv("DSSE_TEST_SIGNED_MSI"), os.Getenv("DSSE_TEST_SIGNED_MSI_ORG")
	if org == "" {
		org = "LANTERN NETWORKS, INC."
	}
	installed := []string{"--service-run", "--update-publisher", "subject:" + org}
	cases := []struct {
		name      string
		args      []string
		found     bool
		readErr   error
		explicit  string
		launches  int
		statusHas string
	}{
		{name: "installed", args: installed, found: true, launches: 1, statusHas: org},
		{name: "installed, confirmed by hand", args: installed, found: true, explicit: "subject:" + org, launches: 1, statusHas: org},
		{name: "installed with =", args: []string{"--service-run", "--update-publisher=subject:" + org}, found: true, launches: 1, statusHas: org},
		{name: "service names none", args: []string{"--service-run"}, found: true, statusHas: "names no --update-publisher"},
		{name: "service names an unusable one", args: []string{"--service-run", "--update-publisher", "thumbprint:not-a-hash"}, found: true, statusHas: "not-a-hash"},
		{name: "service names two", args: append(append([]string{}, installed...), "--update-publisher", "subject:Other"), found: true, statusHas: "more than once"},
		{name: "service unreadable", readErr: errors.New("Access is denied."), statusHas: "could not be read"},
		{name: "a different one by hand", args: installed, found: true, explicit: "subject:Someone Else", statusHas: "cannot replace"},
		{name: "one by hand, none installed", args: []string{"--service-run"}, found: true, explicit: "subject:" + org, statusHas: "cannot replace"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.launches > 0 && signedMSI == "" {
				t.Skip("DSSE_TEST_SIGNED_MSI names no signed release MSI to launch")
			}
			t.Setenv("ProgramData", adminOwnedRoot(t))
			saved := installedUpdaterArgs
			defer func() { installedUpdaterArgs = saved }()
			installedUpdaterArgs = func() ([]string, bool, error) { return tc.args, tc.found, tc.readErr }

			u, err := build(buildOpts{
				planFile:   filepath.Join(t.TempDir(), "missing-local-plan.json"),
				updatePins: strings.Repeat("a", 64), publisher: tc.explicit,
			})
			if err != nil {
				t.Fatal(err)
			}
			if d := u.publisher.Describe(); !strings.Contains(d, tc.statusHas) {
				t.Fatalf("--status says %q, want it to mention %q", d, tc.statusHas)
			}

			src := signedMSI
			if src == "" {
				src = filepath.Join(os.Getenv("ProgramData"), "candidate.msi")
				if err := os.WriteFile(src, []byte("stored installer"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := u.store.Stash(src, "0.5.1"); err != nil {
				t.Fatalf("stash: %v", err)
			}
			if err := u.store.MarkAcceptsRollbackIntent("0.5.1"); err != nil {
				t.Fatal(err)
			}
			plat, ok := u.deps.Platform.(*updateplatform.Platform)
			if !ok {
				t.Fatalf("the updater's platform is %T", u.deps.Platform)
			}
			p := &launchCounter{Platform: plat}
			now := time.Now().UTC()
			j := agentupdate.NewJournal()
			j.Begin("0.5.2", "0.5.1", now.Add(-2*time.Hour))
			j.Enter(agentupdate.PhaseCompleted, now.Add(-time.Hour))
			j.MarkOutcomeReported()
			out, err := agentupdate.Rollback(j, agentupdate.RollbackRequest{ToVersion: "0.5.1", LeavingVersion: "0.5.2"},
				u.deps.Config, p, func(*agentupdate.Journal) error { return nil }, now)
			if err != nil {
				t.Fatal(err)
			}
			if p.launches != tc.launches {
				t.Fatalf("launches = %d, want %d (%s %q)", p.launches, tc.launches, out.Action, out.Reason)
			}
		})
	}
}
