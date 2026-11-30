//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// Seventh review: the list a start seeds from and the move of the ledger into a shared database read the ledger's
// file without its writer's lock, so a change written and then cut off again because it could not be flushed
// was read in the moment it stood there — and the move kept it in the database. Both wait for the writer.
//
// Eighth review: by whatever name they are given. A reader given a symbolic link to the ledger took a lock beside
// the link, another one, and read what the writer was taking back. The writer holds the file itself.
func TestTheLedgersOtherReadersWaitForItsWriter(t *testing.T) {
	path := ledgerFileWithADeviceDisabledSinceItsSnapshot(t)
	clean := ledgerFileBytes(t, path)
	link := filepath.Join(t.TempDir(), "published-inventory.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	// A writer in the middle of a write: bytes no reader may see stand at the end.
	if _, err := f.WriteAt([]byte("in the middle of a write"), int64(len(clean))); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 4)
	for _, name := range []string{path, link} {
		go func() {
			set, err := loadEnrolledInventory(name)
			if _, admitted := set["disabled-since"]; err == nil && admitted {
				err = errors.New("the disabled device is in the list")
			}
			read <- err
		}()
		go func() {
			_, err := readCPStateImportSource(name, "enrolled_inventory")
			read <- err
		}()
	}
	select {
	case err := <-read:
		t.Fatalf("a reader read the file while its writer held it: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := f.Truncate(int64(len(clean))); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := <-read; err != nil {
			t.Fatalf("a reader that waited: %v", err)
		}
	}
}

// Seventh review: a file whose first line was damaged was carried into the shared database as an earlier
// release's ledger, and the database kept it after the file was restored. The move refuses what is not a ledger.
func TestTheMoveIntoTheDatabaseRefusesWhatIsNotALedger(t *testing.T) {
	path := ledgerFileWithADeviceDisabledSinceItsSnapshot(t)
	raw := ledgerFileBytes(t, path)
	raw[0] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCPStateImportSource(path, "enrolled_inventory"); err == nil {
		t.Fatal("a damaged ledger file was read as a ledger")
	}
	other := filepath.Join(t.TempDir(), "some_state.json")
	if err := os.WriteFile(other, []byte("not a ledger, and not read as one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readCPStateImportSource(other, "admin_runtime_state"); err != nil || string(got) != "not a ledger, and not read as one" {
		t.Fatalf("another store's file is carried as it is: %q %v", got, err)
	}
}

// Ninth review: an Edge given a ledger path with a link to a directory and ".." after it, before its ledger was
// first written, wrote it in the directory the link stands in; the system opens the path in the directory above
// the one the link leads to. The write was answered as done, and the ledger was empty when opened again.
func TestTheLedgersFileIsWhereTheSystemOpensItsPath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"etc", "var/lib/dsse"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "var", "lib", "dsse"), filepath.Join(root, "etc", "state")); err != nil {
		t.Fatal(err)
	}
	path := root + "/etc/state/../enrolled_inventory.json"
	open := func() *enrolledinventory.Ledger {
		store, err := cpStateBlobPersister(path, nil, "enrolled_inventory")
		if err != nil {
			t.Fatal(err)
		}
		l := enrolledinventory.NewLedger()
		if err := l.SetPersisterChecked(store); err != nil {
			t.Fatal(err)
		}
		return l
	}
	if _, err := open().EnrollGroupForTenant("device", "org", "org", "", "", "2026-11-19T00:00:00Z", false); err != nil {
		t.Fatal(err)
	}
	if !open().IsAdmitted("device") {
		t.Fatal("the ledger written by the path was empty when opened again by it")
	}
	if _, err := os.Stat(filepath.Join(root, "var", "lib", "enrolled_inventory.json")); err != nil {
		t.Fatalf("the ledger is not where the system opens its path: %v", err)
	}
	if set, err := loadEnrolledInventory(path); err != nil {
		t.Fatal(err)
	} else if _, ok := set["device"]; !ok {
		t.Fatal("a reader by the same path does not find the device")
	}
}

// Eleventh review: the list an Edge seeds from at start reads the ledger's own shape as the ledger reads it — a
// later release's field whose name differs from a known one only by case does not admit a device, and one of
// another type does not stop the start.
func TestTheSeedListReadsTheLedgersShapeAsTheLedgerDoes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	raw := `{"schema_version":"enrolled_inventory_state.v3","entries":{` +
		`"laptop":{"identity":"laptop","enabled":false,"Enabled":true,"colour":{"r":1}},` +
		`"phone":{"identity":"phone","enabled":true,"colour":5}}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := loadEnrolledInventory(path)
	if err != nil {
		t.Fatalf("the list could not be read: %v", err)
	}
	if _, admitted := set["laptop"]; admitted {
		t.Fatal("a field not known admitted a disabled device")
	}
	if _, admitted := set["phone"]; !admitted || len(set) != 1 {
		t.Fatalf("the list holds %v", set)
	}
}
