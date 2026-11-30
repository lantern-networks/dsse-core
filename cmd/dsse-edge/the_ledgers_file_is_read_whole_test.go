package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// The ledger's file holds a snapshot and the changes recorded after it. It is read by more than the ledger: a
// start seeds its static list from it, and a move to a shared database carries it across. Each read it as the
// one snapshot it used to be; read that way now, a device disabled since the snapshot would be enabled in what
// they read.
func ledgerFileWithADeviceDisabledSinceItsSnapshot(t *testing.T) string {
	t.Helper()
	const now = "2026-01-01T00:00:00Z"
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	store, err := cpStateBlobPersister(path, nil, "enrolled_inventory")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.(*blobstore.SnapshotAndChangesFile); !ok {
		t.Fatalf("the ledger's file store is a %T", store)
	}
	l := enrolledinventory.NewLedger()
	if err := l.SetPersisterChecked(store); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"stays", "disabled-since", "enrolled-since"} {
		if _, err := l.EnrollGroupForTenant(id, "org", "org", "", "", now, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.SetEnabledChecked("disabled-since", false, now); err != nil {
		t.Fatal(err)
	}
	snapshot, changes, inThisForm, err := blobstore.ReadSnapshotAndChanges(ledgerFileBytes(t, path))
	if err != nil || !inThisForm || len(changes) == 0 {
		t.Fatalf("the premise: the file holds changes after its snapshot (%d, in this form %v, %v)", len(changes), inThisForm, err)
	}
	if !bytes.Contains(snapshot, []byte(`"stays"`)) || bytes.Contains(snapshot, []byte(`"enrolled-since"`)) {
		t.Fatal("the premise: the snapshot alone is an earlier ledger")
	}
	return path
}

func ledgerFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTheStaticListIsSeededFromTheWholeLedgerFile(t *testing.T) {
	path := ledgerFileWithADeviceDisabledSinceItsSnapshot(t)
	set, err := loadEnrolledInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set["disabled-since"]; ok {
		t.Error("a device disabled since the snapshot is in the list a start seeds from")
	}
	for _, id := range []string{"stays", "enrolled-since"} {
		if _, ok := set[id]; !ok {
			t.Errorf("%s is missing from the list a start seeds from: %v", id, set)
		}
	}
	// A file that does not check is an error, not an empty list.
	damaged := ledgerFileBytes(t, path)
	damaged[len(damaged)-10] ^= 0x01
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadEnrolledInventory(path); err == nil {
		t.Error("a ledger file that does not check was read as a list")
	}
}

func TestTheWholeLedgerIsCarriedAcrossToASharedStore(t *testing.T) {
	path := ledgerFileWithADeviceDisabledSinceItsSnapshot(t)
	carried, err := readCPStateImportSource(path, "enrolled_inventory")
	if err != nil {
		t.Fatal(err)
	}
	var read struct {
		Entries map[string]struct {
			Enabled bool `json:"enabled"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(carried, &read); err != nil {
		t.Fatalf("what is carried across is not the ledger's snapshot: %v", err)
	}
	if len(read.Entries) != 3 || read.Entries["disabled-since"].Enabled || !read.Entries["enrolled-since"].Enabled {
		t.Fatalf("what is carried across: %+v", read.Entries)
	}
	// Every other store's file is its blob, byte for byte.
	other := filepath.Join(t.TempDir(), "high_risk.json")
	if err := os.WriteFile(other, []byte(`{"anything":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readCPStateImportSource(other, "high_risk"); err != nil || string(got) != `{"anything":1}` {
		t.Fatalf("another store's file was carried across as %q (%v)", got, err)
	}
	// And a ledger file an earlier release wrote — the snapshot alone — is carried as it is.
	plain := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	body := `{"schema_version":"enrolled_inventory_state.v2","entries":{}}`
	if err := os.WriteFile(plain, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readCPStateImportSource(plain, "enrolled_inventory"); err != nil || string(got) != body {
		t.Fatalf("an earlier release's ledger file was carried across as %q (%v)", got, err)
	}
}
