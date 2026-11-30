package enrolledinventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// Twelfth review of 2026-11-20, P1: a claim that named no device registered an entry under the empty name; a
// snapshot took it, and a start then refused to read the ledger. A claim names its device, and nothing the reader
// refuses is written — as a whole, as a change after the snapshot, as rows, or into a shared store under its lock.
func TestAClaimNamesItsDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := ledgerOnFile(t, path)
	enrolAtTheDoor(t, l, "laptop")
	for _, nobody := range []string{"", "   "} {
		if ok, _, _, err := l.ClaimForAnIssuer(context.Background(), "org", nobody, "", 0, "t"); ok || !errors.Is(err, errNoName) {
			t.Fatalf("a claim of %q: %v %v", nobody, ok, err)
		}
	}
	if _, held := l.EntryFor(""); held {
		t.Fatal("a claim of no name registered one")
	}
	if fresh := ledgerOnFile(t, path); !fresh.IsAdmitted("laptop") {
		t.Fatal("the ledger a start reads lost what it held")
	}
}

func TestNothingTheReaderRefusesIsWritten(t *testing.T) {
	refused := map[string]func(map[string]Entry){
		"an entry of no name": func(m map[string]Entry) { m[""] = Entry{Enabled: true} },
		"a claim of a permission not given": func(m map[string]Entry) {
			e := m["laptop"]
			e.ClaimedAt, e.ClaimedNonce = "t", e.ReenrolmentNonce+1
			m["laptop"] = e
		},
		"a claim's permission with no time": func(m map[string]Entry) {
			e := m["laptop"]
			e.ReenrolmentNonce, e.ClaimedNonce = 1, 1
			m["laptop"] = e
		},
	}
	for what, damage := range refused {
		t.Run("file/"+what, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
			l := ledgerOnFile(t, path)
			enrolAtTheDoor(t, l, "laptop")
			before := mustReadFile(t, path)
			l.mu.Lock()
			damage(l.entries)
			err := l.persistCheckedLocked()
			l.mu.Unlock()
			if !errors.Is(err, ErrEntryDoesNotHold) || !refusedByTheStore(err) {
				t.Fatalf("%s was saved: %v", what, err)
			}
			if !bytes.Equal(before, mustReadFile(t, path)) {
				t.Fatalf("%s reached the file", what)
			}
		})
		t.Run("shared/"+what, func(t *testing.T) {
			store := &erasureContextStore{}
			l := NewLedger()
			if err := l.SetPersisterChecked(store); err != nil {
				t.Fatal(err)
			}
			if _, err := l.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "", "", "t", false); err != nil {
				t.Fatal(err)
			}
			before := bytes.Clone(store.data)
			if _, err := l.mutateShared(context.Background(), func(c *Ledger) error { damage(c.entries); return nil }); !errors.Is(err, ErrEntryDoesNotHold) {
				t.Fatalf("%s was written under the store's lock: %v", what, err)
			}
			if !bytes.Equal(before, store.data) {
				t.Fatalf("%s reached the store", what)
			}
		})
		t.Run("rows/"+what, func(t *testing.T) {
			db := newLedgerRowsForTest()
			l := openLedger(t, db)
			enrolOnRows(t, l, "laptop", "org")
			stored := db.stored
			if _, err := l.mutateShared(context.Background(), func(c *Ledger) error { damage(c.entries); return nil }); !errors.Is(err, ErrEntryDoesNotHold) {
				t.Fatalf("%s was written as rows: %v", what, err)
			}
			if db.stored != stored {
				t.Fatalf("%s reached the rows", what)
			}
		})
	}
}

// Twelfth review, P2: the reader took a claim's time and permission that no writer makes together.
func TestAClaimIsOfAPermissionGiven(t *testing.T) {
	for what, row := range map[string]string{
		"a permission with no time":         `{"identity":"laptop","enabled":true,"reenrolment_nonce":1,"claimed_nonce":1}`,
		"a permission not given yet":        `{"identity":"laptop","enabled":true,"claimed_at":"t","claimed_nonce":2,"reenrolment_nonce":1}`,
		"a time and a permission (control)": `{"identity":"laptop","enabled":true,"claimed_at":"t","claimed_nonce":1,"reenrolment_nonce":1}`,
	} {
		_, err := decodeEntryRow("laptop", []byte(row), enrolledInventoryStateSchemaVersion)
		if control := what == "a time and a permission (control)"; control != (err == nil) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// Twelfth review, P2: a device seeded with no registration, permitted to enrol again, kept none, and a report of the
// enrolment before — which names neither registration nor permission — took the new permission.
func TestAPermissionToEnrolAgainNamesARegistration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	seeded := `{"schema_version":"enrolled_inventory_state.v2","entries":{"printer":{"identity":"printer","enabled":true,"tenant_id":"org"}}}`
	if err := os.WriteFile(path, []byte(seeded), 0o600); err != nil {
		t.Fatal(err)
	}
	l := ledgerOnFile(t, path)
	if e, _ := l.EntryFor("printer"); e.Registration != "" {
		t.Fatalf("the premise: a seeded device names no registration: %+v", e)
	}
	e, _, err := l.AllowReenrolment("printer", "org", "t")
	if err != nil {
		t.Fatal(err)
	}
	if !isMark(e.Registration) {
		t.Fatalf("a permission to enrol again named no registration: %+v", e)
	}
	if _, err := l.recordEnrolmentReport("printer", "org", "", "", "old-machine", "t", MadeUnder{}); !errors.Is(err, ErrRegistrationEnded) {
		t.Fatalf("a report of the enrolment before took the new permission: %v", err)
	}
	one := 1
	if _, err := l.recordEnrolmentReport("printer", "org", "", "", "new-machine", "t", MadeUnder{Registration: e.Registration, Grant: &one}); err != nil {
		t.Fatalf("a report of the enrolment the permission is for: %v", err)
	}
}

// Twelfth review, P2: a claim taken on a device no organization owns yet could be given back only by its owner, and
// it has none until its report. The claim and its release ask the same of the organization.
func TestAClaimOnADeviceNobodyOwnsIsGivenBack(t *testing.T) {
	ctx := context.Background()
	l := NewLedger()
	made, err := l.EnrollGroupForTenant("printer", "", "", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, reason, err := l.ClaimForAnIssuer(ctx, "org", "printer", made.Registration, 0, "t"); !ok || err != nil {
		t.Fatalf("the premise: a claim on a device nobody owns: %v %v", reason, err)
	}
	if err := l.ReleaseForAnIssuer(ctx, "org", "printer", made.Registration, 0); err != nil {
		t.Fatal(err)
	}
	if e, _ := l.EntryFor("printer"); e.ClaimedAt != "" || e.TenantID != "" {
		t.Fatalf("the claim on a device nobody owns was not given back: %+v", e)
	}
	if ok, _, reason, _ := l.ClaimForAnIssuer(ctx, "org", "printer", made.Registration, 0, "t"); !ok {
		t.Fatalf("the claim given back could not be taken again: %v", reason)
	}
	// Another organization's release gives back nothing of a device another owns.
	if _, err := l.recordEnrolmentReport("printer", "org", "", "", "m", "t", MadeUnder{Registration: made.Registration, Grant: new(int)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.AllowReenrolment("printer", "org", "t"); err != nil {
		t.Fatal(err)
	}
	e, _ := l.EntryFor("printer")
	if ok, _, _, _ := l.ClaimForAnIssuer(ctx, "org", "printer", e.Registration, 1, "t"); !ok {
		t.Fatal("the premise: the owner's claim under the permission in force")
	}
	if err := l.ReleaseForAnIssuer(ctx, "other", "printer", e.Registration, 1); err != nil {
		t.Fatal(err)
	}
	if e, _ := l.EntryFor("printer"); e.ClaimedAt == "" {
		t.Fatal("another organization gave back the owner's claim")
	}
}

// Twelfth review, P2: a change whose save failed before anything reached the store — a directory that could not be
// used, a transaction that did not reach COMMIT — was answered from memory as if it stood.
func TestAChangeThatFailedBeforeWritingIsPutBack(t *testing.T) {
	t.Run("a directory that cannot be used", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "inventory")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		l := ledgerOnFile(t, filepath.Join(dir, "enrolled_inventory.json"))
		if _, err := l.EnrollGroupForTenant("printer", "org", "org", "first", "", "t", false); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(dir, dir+".kept"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := l.SetGroup("printer", "second", "t"); !errors.Is(err, blobstore.ErrWriteNotCommitted) {
			t.Fatalf("a save that could not open its file: %v", err)
		}
		if e, _ := l.EntryFor("printer"); e.Group != "first" {
			t.Fatalf("a change that was not written is answered: %+v", e)
		}
		g, err := l.CreateGroup("laptops", "org", "", "", "t")
		if err == nil {
			t.Fatal("the premise: the group could not be saved")
		}
		if _, held := l.GroupByID(g.ID); held || len(l.ListGroups()) != 0 {
			t.Fatal("a group that was not written is answered")
		}
	})
	t.Run("a transaction that did not reach COMMIT", func(t *testing.T) {
		store := &notCommitted{}
		l := NewLedger()
		if err := l.SetPersisterChecked(store); err != nil {
			t.Fatal(err)
		}
		if _, err := l.EnrollGroupForTenant("printer", "org", "org", "first", "", "t", false); err != nil {
			t.Fatal(err)
		}
		store.fail = true
		if _, _, err := l.SetGroup("printer", "second", "t"); err == nil {
			t.Fatal("the premise: the save failed")
		}
		if e, _ := l.EntryFor("printer"); e.Group != "first" {
			t.Fatalf("a change that did not reach COMMIT is answered: %+v", e)
		}
	})
	t.Run("a file another process wrote", func(t *testing.T) {
		// A store that says only that another process wrote it, and not that nothing was written.
		path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
		l := NewLedger()
		if err := l.SetPersisterChecked(blobstore.NewSingleWriterFilePersister(blobstore.FilePersister{Path: path})); err != nil {
			t.Fatal(err)
		}
		if _, err := l.EnrollGroupForTenant("printer", "org", "org", "first", "", "t", false); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(mustReadFile(t, path), ' '), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := l.SetGroup("printer", "second", "t"); !errors.Is(err, blobstore.ErrConcurrentWriter) {
			t.Fatalf("a save over another process's file: %v", err)
		}
		if e, _ := l.EntryFor("printer"); e.Group != "first" {
			t.Fatalf("a change refused for another writer is answered: %+v", e)
		}
	})
	t.Run("a record that never reached the file is written whole", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
		store := &failingFile{SnapshotAndChangesFile: blobstore.NewSnapshotAndChangesFile(path), failMarked: true}
		l := NewLedger()
		if err := l.SetPersisterChecked(store); err != nil {
			t.Fatal(err)
		}
		enrolAtTheDoor(t, l, "x")
		enrolAtTheDoor(t, l, "y")
		wholes := store.wholes
		store.failNext = 1
		if _, err := l.SetEnabledChecked("x", false, rowsNow); err != nil {
			t.Fatalf("a record that never reached the file was not followed by the whole: %v", err)
		}
		if store.wholes != wholes+1 {
			t.Fatal("the whole was not written")
		}
		if ledgerOnFile(t, path).IsAdmitted("x") {
			t.Fatal("a start admits a device disabled")
		}
	})
}

// notCommitted is a database's store whose save may fail before COMMIT.
type notCommitted struct {
	data []byte
	fail bool
}

func (s *notCommitted) Load() ([]byte, error) { return bytes.Clone(s.data), nil }
func (s *notCommitted) Save(b []byte) error {
	if s.fail {
		return fmt.Errorf("begin: connection refused: %w", blobstore.ErrWriteNotCommitted)
	}
	s.data = bytes.Clone(b)
	return nil
}

// Twelfth review, P2: an erasure takes, from a claim store kept apart from the entries, the claims of the erased
// names whoever took them; and the claims an Edge takes through a control plane, which are on the entries, are not
// asked of it.
func TestAnErasureTakesTheClaimsOfTheNamesItErased(t *testing.T) {
	l := NewLedger()
	if _, err := l.EnrollGroupForTenant("laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	table := newStubClaimer()
	table.current["org"] = "the-first"
	table.BackfillClaims(context.Background(), []IdentityClaim{{TenantID: "org", Identity: "laptop", Grant: 0}})
	l.SetIdentityClaimer(table)
	if _, err := l.RemoveTenantContext(ErasingTheIncarnation(context.Background(), "the-first"), "org"); err != nil {
		t.Fatal(err)
	}
	if table.held["org\x00laptop"] {
		t.Fatal("the erasure left the claim of a name it erased")
	}
	// A claimer that keeps no claims of its own is not asked.
	asked := &releaseCounter{}
	m := NewLedger()
	if _, err := m.EnrollGroupForTenant("laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	m.SetIdentityClaimer(asked)
	if _, err := m.RemoveTenantChecked("org"); err != nil {
		t.Fatal(err)
	}
	if asked.releases != 0 {
		t.Fatalf("a control plane was asked to give back %d claims that went with its entries", asked.releases)
	}
}

// releaseCounter is a claimer that keeps no claims apart from the entries: a control plane, asked by an Edge.
type releaseCounter struct{ releases int }

func (r *releaseCounter) ClaimIdentity(context.Context, string, string, string, int) (bool, string, error) {
	return true, "", nil
}
func (r *releaseCounter) ReleaseIdentity(context.Context, string, string, string, int) error {
	r.releases++
	return nil
}
func (r *releaseCounter) BackfillClaims(context.Context, []IdentityClaim) (int, error) { return 0, nil }
