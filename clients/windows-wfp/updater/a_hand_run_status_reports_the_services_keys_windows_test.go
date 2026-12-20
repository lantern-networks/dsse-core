//go:build windows

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// statusOutput runs printStatus and returns what it printed.
func statusOutput(t *testing.T, u *updater) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	func() {
		defer func() { os.Stdout = saved }()
		printStatus(u)
	}()
	_ = w.Close()
	return <-done
}

// A --status run by hand, with no keys of its own, reports the update and plan keys the DsseUpdater service
// verifies with: their number and the verdicts they give, never their values. A service that holds none is
// reported as such, and one whose configuration cannot be read is not reported as holding none.
func TestAHandRunStatusReportsTheServicesKeys(t *testing.T) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	cases := []struct {
		name    string
		args    []string
		readErr error
		has     []string
		hasNot  []string
	}{
		{
			name: "keys only on the service",
			args: []string{"--service-run", "--update-pin", a + "," + b, "--plan-pin", c,
				"--update-publisher", "subject:LANTERN NETWORKS, INC."},
			has:    []string{"pinned keys     : 2", "plan keys       : 1", "service's registration"},
			hasNot: []string{"NEVER update", a, b, c},
		},
		{
			name:   "no keys on the service either",
			args:   []string{"--service-run", "--update-publisher", "subject:LANTERN NETWORKS, INC."},
			has:    []string{"pinned keys     : 0", "NEVER update", "service's registration"},
			hasNot: []string{"could not be checked"},
		},
		{
			name:    "the service cannot be read",
			readErr: errors.New("Access is denied."),
			has:     []string{"could not be checked", "not a count of zero"},
			hasNot:  []string{"pinned keys     : 0", "NEVER update"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ProgramData", t.TempDir())
			saved := installedUpdaterArgs
			defer func() { installedUpdaterArgs = saved }()
			installedUpdaterArgs = func() ([]string, bool, error) { return tc.args, tc.readErr == nil, tc.readErr }

			u, err := build(buildOpts{planFile: filepath.Join(t.TempDir(), "missing-local-plan.json")})
			if err != nil {
				t.Fatal(err)
			}
			out := statusOutput(t, u)
			for _, want := range tc.has {
				if !strings.Contains(out, want) {
					t.Errorf("--status does not say %q:\n%s", want, out)
				}
			}
			for _, not := range tc.hasNot {
				if strings.Contains(out, not) {
					t.Errorf("--status says %q:\n%s", not, out)
				}
			}
		})
	}
}
