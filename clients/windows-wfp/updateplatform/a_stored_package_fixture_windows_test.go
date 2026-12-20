//go:build windows

package updateplatform

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/authenticode"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/rollbackstore"
)

// adminOwnedRoot is a fixture root whose ancestry the store's checks can accept: under %WINDIR%\Temp, inheritance
// broken, SYSTEM and Administrators only, owned by Administrators (the shape production creates as SYSTEM). See
// rollbackstore's testStoreRoot for why t.TempDir() cannot be.
func adminOwnedRoot(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.Getenv("SystemRoot"), "Temp")
	dir, err := os.MkdirTemp(base, "dsse-upl-")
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

// storedPackage stores src as the package for version the way an install does: stashed into a protected store
// and marked as admitting a declared rollback. src empty stores a few placeholder bytes.
func storedPackage(t *testing.T, version, src string) (*rollbackstore.Store, string) {
	t.Helper()
	root := adminOwnedRoot(t)
	if src == "" {
		src = filepath.Join(root, "candidate.msi")
		if err := os.WriteFile(src, []byte("stored installer"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	store := rollbackstore.New(filepath.Join(root, "rollback"))
	pkg, err := store.Stash(src, version)
	if err != nil {
		t.Fatalf("stash: %v", err)
	}
	if err := store.MarkAcceptsRollbackIntent(version); err != nil {
		t.Fatalf("mark: %v", err)
	}
	return store, pkg
}

// signedAs makes the publisher gate read sig for every package and counts how often it was asked.
func signedAs(t *testing.T, sig authenticode.Sig) *int {
	t.Helper()
	saved := packageSignature
	t.Cleanup(func() { packageSignature = saved })
	asked := 0
	packageSignature = func(string) authenticode.Sig { asked++; return sig }
	return &asked
}

// lanternSig is a valid signature by the organisation the tests require, from the certificate with thumbprint.
func lanternSig(thumbprint string) authenticode.Sig {
	return authenticode.Sig{Valid: true, Publisher: "Lantern Networks, Inc.", Org: "Lantern Networks, Inc.",
		Thumbprint: thumbprint}
}
