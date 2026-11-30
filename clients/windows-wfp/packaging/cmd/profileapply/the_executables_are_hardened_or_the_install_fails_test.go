package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestAnExecutableThatCouldNotBeHardenedFailsTheStep(t *testing.T) {
	here := func() (string, error) { return `C:\Program Files\DSSE`, nil }
	for name, tc := range map[string]struct {
		directory func() (string, error)
		harden    func(string) ([]string, error)
		want      int
		says      string
	}{
		"all hardened": {here, func(string) ([]string, error) { return []string{"dsse-steer.exe  administrators and SYSTEM only"}, nil }, 0,
			"executable by administrators and SYSTEM only"},
		"one of six could not be": {here, func(string) ([]string, error) {
			return []string{"dsse-steer.exe  administrators and SYSTEM only", "★ dsse-updater.exe could NOT be hardened: access is denied"},
				errors.New("these remain runnable by a standard user: dsse-updater.exe")
		}, 1, "remain runnable by a standard user: dsse-updater.exe"},
		"nothing found to harden": {here, func(string) ([]string, error) { return nil, errors.New("no executables found") }, 1, "no executables found"},
		"the directory is unknown": {func() (string, error) { return "", errors.New("locate this executable: gone") },
			func(string) ([]string, error) { t.Fatal("hardening ran without a directory"); return nil, nil }, 1, "locate this executable"},
	} {
		var out, errOut bytes.Buffer
		got := hardenBinariesStep(tc.directory, tc.harden, &out, &errOut)
		if got != tc.want {
			t.Fatalf("%s: the step ended %d, want %d", name, got, tc.want)
		}
		if !strings.Contains(out.String()+errOut.String(), tc.says) {
			t.Fatalf("%s: the step does not say %q: %s%s", name, tc.says, out.String(), errOut.String())
		}
		if tc.want != 0 && strings.Contains(out.String(), "the agent binaries are executable by administrators and SYSTEM only") {
			t.Fatalf("%s: the step failed and still says the executables are protected", name)
		}
	}
}
