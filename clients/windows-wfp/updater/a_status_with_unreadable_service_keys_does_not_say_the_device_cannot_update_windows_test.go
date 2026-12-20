//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/updateplatform"
)

// A --status run by hand that could not read the DsseUpdater service's keys does not know which keys the
// service verifies with, so it cannot say the device is unable to update, or that a manifest or a rollout plan
// is broken or substituted: every judgement that needs the keys is reported as not checked, and what does not
// need them (the running version, the window, the journal) is still shown. The whole output is checked without
// regard to case, whether or not a manifest and a plan are present.
func TestAStatusWithUnreadableServiceKeysDoesNotSayTheDeviceCannotUpdate(t *testing.T) {
	forbidden := []string{"never update", "can never", "refused", "substitut", "broken release", "tamper",
		"corrupt", "did not verify", "unverified"}
	for _, present := range []bool{false, true} {
		name := "nothing published"
		if present {
			name = "a manifest and a plan are present"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("ProgramData", t.TempDir())
			saved := installedUpdaterArgs
			defer func() { installedUpdaterArgs = saved }()
			installedUpdaterArgs = func() ([]string, bool, error) { return nil, false, errors.New("Access is denied.") }

			plan := filepath.Join(t.TempDir(), "update-plan.json")
			if present {
				m := updateplatform.DefaultManifestPath()
				if err := os.MkdirAll(filepath.Dir(m), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(m, []byte(`{"payloadType":"x","payload":"","signatures":[]}`), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(plan, []byte(`{"payloadType":"x","payload":"","signatures":[]}`), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			u, err := build(buildOpts{planFile: filepath.Join(t.TempDir(), "missing-local-plan.json"), rolloutFile: plan})
			if err != nil {
				t.Fatal(err)
			}
			out := statusOutput(t, u)
			low := strings.ToLower(out)
			for _, not := range forbidden {
				if strings.Contains(low, not) {
					t.Errorf("with the service's keys unknown, --status says %q:\n%s", not, out)
				}
			}
			for _, want := range []string{"could not be checked", "not a count of zero", "running version",
				"window", "journal", "manifest        : not checked", "rollout plan    : not checked"} {
				if !strings.Contains(out, want) {
					t.Errorf("--status does not say %q:\n%s", want, out)
				}
			}
		})
	}
}
