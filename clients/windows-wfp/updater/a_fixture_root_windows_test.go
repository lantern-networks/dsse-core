//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// adminOwnedRoot is a fixture root whose ancestry the rollback store's checks can accept: under %WINDIR%\Temp,
// inheritance broken, SYSTEM and Administrators only, owned by Administrators. t.TempDir() sits under a folder
// the test's user owns, which those checks refuse by design.
func adminOwnedRoot(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.Getenv("SystemRoot"), "Temp")
	dir, err := os.MkdirTemp(base, "dsse-upd-")
	if err != nil {
		t.Skipf("create an administrator-owned fixture root under %s: %v", base, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	for _, args := range [][]string{
		{dir, "/inheritance:r"},
		{dir, "/grant", "*S-1-5-18:(OI)(CI)F"},
		{dir, "/grant", "*S-1-5-32-544:(OI)(CI)F"},
		{dir, "/setowner", "*S-1-5-32-544"},
	} {
		if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
			t.Skipf("icacls %v: %v (%s)", args, err, strings.TrimSpace(string(out)))
		}
	}
	return dir
}
