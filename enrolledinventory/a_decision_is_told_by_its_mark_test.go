package enrolledinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
)

const laterThanRows = "2026-01-02T00:00:00Z"

// sameRefusal reports whether two answers before enrolment are the same answer.
func sameRefusal(a, b error) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return errors.Is(a, b) || errors.Is(b, a) || a.Error() == b.Error()
}

// failRetirementHere enrols device and a device of another organization, and fails a retirement of target on a.
func failRetirementHere(t *testing.T, db *rowsForTest, a *Ledger, device string) {
	t.Helper()
	enrolOnRows(t, a, device, "target")
	enrolOnRows(t, a, "elsewhere", "other")
	db.failNext = 1
	if _, err := a.RetireTenantContext(context.Background(), "target", rowsNow); err == nil {
		t.Fatal("the premise: the retirement failed here")
	}
	if !a.IsRefused(device) {
		t.Fatal("the premise: what the retirement read is refused")
	}
}

// readAgain reads the store again on a: by a reload, which for rows reads only what changed, or by a write of
// another organization, which reads the whole of it while an organization is being retired.
func readAgain(t *testing.T, a *Ledger, byReload bool) {
	t.Helper()
	if byReload {
		if _, err := a.ReloadFromStore(); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, _, err := a.SetKindContext(context.Background(), "elsewhere", "other", "service", laterThanRows); err != nil {
		t.Fatal(err)
	}
}

// Eighth review, P1. A device of a retirement that failed here was let in again when another control plane only
// DESCRIBED it — saved its device group, recorded the machine it reported, its kind, its own enrolment report —
// because any field of it differing from what the retirement read was taken for a decision. None of them admits
// anything, and the device stays refused here until the retirement is retried.
func TestADescriptionMadeElsewhereDoesNotLetARetiredDeviceIn(t *testing.T) {
	ctx := context.Background()
	describe := map[string]func(t *testing.T, b *Ledger){
		"its device group saved": func(t *testing.T, b *Ledger) {
			if _, _, err := b.SetGroupContext(ctx, "device", "target", "ring-2", laterThanRows); err != nil {
				t.Fatal(err)
			}
		},
		"the machine it reported": func(t *testing.T, b *Ledger) {
			if err := b.RecordReportedMachineContext(ctx, "device", "target", "machine-1", laterThanRows); err != nil {
				t.Fatal(err)
			}
		},
		"its kind": func(t *testing.T, b *Ledger) {
			if _, _, err := b.SetKindContext(ctx, "device", "target", "service", laterThanRows); err != nil {
				t.Fatal(err)
			}
		},
		"its own enrolment reported": func(t *testing.T, b *Ledger) {
			held, _ := b.EntryFor("device")
			grant := held.ReenrolmentNonce
			if _, err := b.RecordEnrolmentReportContext(ctx, "device", "target", "", "", "machine-2", laterThanRows,
				MadeUnder{Registration: held.Registration, Grant: &grant}); err != nil {
				t.Fatal(err)
			}
		},
		"another organization's device changed": func(t *testing.T, b *Ledger) {
			if _, _, err := b.SetKindContext(ctx, "elsewhere", "other", "service", laterThanRows); err != nil {
				t.Fatal(err)
			}
		},
		"its group renamed": func(t *testing.T, b *Ledger) {
			g, err := b.CreateGroupContext(ctx, "ring", "target", "", "", rowsNow)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.SetGroupContext(ctx, "device", "target", "ring", rowsNow); err != nil {
				t.Fatal(err)
			}
			name := "ring-renamed"
			if _, _, err := b.UpdateGroupContext(ctx, g.ID, "target", &name, nil, nil, laterThanRows); err != nil {
				t.Fatal(err)
			}
		},
	}
	for what, change := range describe {
		for _, asRows := range []bool{true, false} {
			for _, byReload := range []bool{true, false} {
				db, open := sharedLedgers(t, asRows)
				a := open()
				failRetirementHere(t, db, a, "device")
				b := open()
				change(t, b)
				if fresh := open(); !fresh.IsAdmitted("device") {
					t.Fatalf("%s: the premise: the store holds the device admitted", what)
				}
				readAgain(t, a, byReload)
				if a.IsAdmitted("device") || !a.IsRefused("device") {
					t.Errorf("%s (rows=%v reload=%v): the device of a retirement that failed is admitted here again", what, asRows, byReload)
				}
				if err := a.WouldRefuseEnrolment("device", "target", ""); !errors.Is(err, ErrOrganizationBeingRetired) && !errors.Is(err, ErrIdentityDisabled) {
					t.Errorf("%s (rows=%v reload=%v): before enrolment it is answered %v", what, asRows, byReload, err)
				}
				if len(a.retiring) != 1 {
					t.Errorf("%s (rows=%v reload=%v): the organization is no longer being retired here", what, asRows, byReload)
				}
			}
		}
	}
}

// Eighth review, P1, the other way. An act that ADMITS a device, made on another control plane after the
// retirement failed here, is followed here as every reader of the store follows it — even when it leaves every
// field as the retirement read it: the organization erased and the device registered again in the same second,
// a device disabled and enabled again. Followed at the next reading of the store, whichever kind.
func TestAnActThatAdmitsElsewhereIsFollowedEvenWhenTheFieldsAreTheSame(t *testing.T) {
	ctx := context.Background()
	admit := map[string]func(t *testing.T, b *Ledger){
		"made again in the same second": func(t *testing.T, b *Ledger) {
			if _, err := b.RemoveTenantContext(ctx, "target"); err != nil {
				t.Fatal(err)
			}
			enrolOnRows(t, b, "device", "target")
		},
		"disabled and enabled again": func(t *testing.T, b *Ledger) {
			for _, enabled := range []bool{false, true} {
				if _, err := b.SetEnabledContext(ctx, "device", "target", enabled, rowsNow); err != nil {
					t.Fatal(err)
				}
			}
		},
		"retired and permitted to enrol again": func(t *testing.T, b *Ledger) {
			if _, err := b.RetireTenantContext(ctx, "target", rowsNow); err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.AllowReenrolmentContext(ctx, "device", "target", laterThanRows); err != nil {
				t.Fatal(err)
			}
		},
	}
	for what, act := range admit {
		for _, asRows := range []bool{true, false} {
			for _, byReload := range []bool{true, false} {
				db, open := sharedLedgers(t, asRows)
				a := open()
				failRetirementHere(t, db, a, "device")
				before, _ := open().EntryFor("device")
				b := open()
				act(t, b)
				fresh := open()
				after, _ := fresh.EntryFor("device")
				if what != "retired and permitted to enrol again" && (before.Enabled != after.Enabled || before.RemovedAt != after.RemovedAt || before.UpdatedAt != after.UpdatedAt) {
					t.Fatalf("%s: the premise: the fields are as they were", what)
				}
				readAgain(t, a, byReload)
				if a.IsAdmitted("device") != fresh.IsAdmitted("device") || !fresh.IsAdmitted("device") {
					t.Errorf("%s (rows=%v reload=%v): admitted here=%v, by a control plane that reads the store=%v", what, asRows, byReload, a.IsAdmitted("device"), fresh.IsAdmitted("device"))
				}
				if here, there := a.WouldRefuseEnrolment("device", "target", ""), fresh.WouldRefuseEnrolment("device", "target", ""); !sameRefusal(here, there) {
					t.Errorf("%s (rows=%v reload=%v): before enrolment answered %v here and %v there", what, asRows, byReload, here, there)
				}
				if len(a.retiring) != 0 {
					t.Errorf("%s (rows=%v reload=%v): the organization is still being retired here", what, asRows, byReload)
				}
			}
		}
	}
}

// Eighth review, P3. A retry that failed again showed a device registered between the two failures as retired
// since the first — before it was registered. Each device is retired since the retirement first included it.
func TestARetryKeepsWhenEachDeviceWasFirstRetired(t *testing.T) {
	ctx := context.Background()
	const firstFailure, registered, retried = "2026-01-01T09:00:00Z", "2026-01-01T12:00:00Z", "2026-01-01T13:00:00Z"
	for _, asRows := range []bool{true, false} {
		db, open := sharedLedgers(t, asRows)
		a := open()
		enrolOnRows(t, a, "earlier", "target")
		db.failNext = 1
		if _, err := a.RetireTenantContext(ctx, "target", firstFailure); err == nil {
			t.Fatal("the premise: the first retirement failed")
		}
		if _, err := open().EnrollGroupForTenantContext(ctx, "added-after", "target", "target", "", "", registered, false); err != nil {
			t.Fatal(err)
		}
		db.failNext = 1
		if _, err := a.RetireTenantContext(ctx, "target", retried); err == nil {
			t.Fatal("the premise: the retry failed")
		}
		for _, reloaded := range []bool{false, true} {
			if reloaded {
				if _, err := a.ReloadFromStore(); err != nil {
					t.Fatal(err)
				}
			}
			for id, want := range map[string]string{"earlier": firstFailure, "added-after": retried} {
				e, ok := a.EntryFor(id)
				if !ok || e.RemovedAt != want || !a.IsRefused(id) {
					t.Errorf("rows=%v reloaded=%v: %s is shown retired since %q (refused=%v); want since %s", asRows, reloaded, id, e.RemovedAt, a.IsRefused(id), want)
				}
			}
		}
	}
}

// Eighth review, P2. A ledger kept as rows that could not read its store applied the control plane's list in
// memory only; read again once the store was back, it found the version unmoved, skipped the reading, and went on
// holding what the store does not. What is held and not saved is read over whole.
func TestWhatWasAppliedAndNotSavedIsReadOverWhole(t *testing.T) {
	db := &rowsThatCannotBeRead{rowsForTest: newLedgerRowsForTest()}
	open := func() *Ledger {
		l := NewLedger()
		l.KeepNewLedgersAsRows()
		if err := l.SetPersisterChecked(db); err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := open()
	if _, err := l.EnrollGroupForTenantContext(context.Background(), "device", "org", "org", "", "stored note", rowsNow, false); err != nil {
		t.Fatal(err)
	}
	db.unreadable = true
	if _, err := l.ReloadFromStore(); err == nil {
		t.Fatal("the premise: the store cannot be read")
	}
	entries := l.Authoritative()
	entries[0].Note = "applied and not saved"
	if err := l.MergeAuthoritative(entries, rowsNow); err != nil {
		t.Fatal(err)
	}
	db.unreadable = false
	changed, err := l.ReloadFromStore()
	if err != nil {
		t.Fatal(err)
	}
	held, _ := l.EntryFor("device")
	stored, _ := open().EntryFor("device")
	if !changed || held.Note != stored.Note {
		t.Fatalf("read again: changed=%v, held %q while the store holds %q", changed, held.Note, stored.Note)
	}
}

type rowsThatCannotBeRead struct {
	*rowsForTest
	unreadable bool
}

func (r *rowsThatCannotBeRead) RowsVersion(ctx context.Context) (bool, int64, error) {
	if r.unreadable {
		return false, 0, errors.New("the store cannot be read")
	}
	return r.rowsForTest.RowsVersion(ctx)
}

// Eighth review, P2. Every bundle carries the erasures of organizations long gone, so that an Edge offline then
// still erases them; each delivery wrote the whole ledger again for each of them, holding the lock every
// admission takes. A file this process wrote whole, with nothing after its snapshot and nothing of the
// organization in it, is not written again. One that may still hold something of it is.
func TestAnErasureOfWhatTheFileDoesNotHoldWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	store := &failingFile{SnapshotAndChangesFile: blobstore.NewSnapshotAndChangesFile(path)}
	l := NewLedger()
	if err := l.SetPersisterChecked(store); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, l, "stays", "org")
	l.ReplaceAll(l.Authoritative(), rowsNow) // nothing changed: nothing written
	if _, err := l.RemoveTenantChecked("someone-else"); err != nil {
		t.Fatal(err)
	}
	if count, _ := store.ChangesRecorded(); count != 0 {
		t.Fatalf("the premise: the file is written whole, with %d changes after it", count)
	}
	before, wholes := mustReadFile(t, path), store.wholes
	for range 3 {
		for _, gone := range []string{"gone-1", "gone-2"} {
			if _, err := l.RemoveTenantChecked(gone); err != nil {
				t.Fatal(err)
			}
		}
	}
	if store.wholes != wholes || !bytes.Equal(before, mustReadFile(t, path)) {
		t.Fatalf("erasures of what the file does not hold wrote it %d times", store.wholes-wholes)
	}
	// A change recorded after the snapshot may name the organization: the file is written whole.
	enrolOnRows(t, l, "recorded-after", "org")
	if _, err := l.RemoveTenantChecked("gone-1"); err != nil {
		t.Fatal(err)
	}
	if store.wholes != wholes+1 {
		t.Fatal("an erasure over a file with changes after its snapshot did not write it whole")
	}
	// A save that failed leaves what the file holds unknown here: the next erasure writes it whole.
	store.failNext = 1 // the line, whose outcome is not known: no whole follows it (twelfth review)
	if _, err := l.SetEnabledChecked("stays", false, laterThanRows); err == nil {
		t.Fatal("the premise: the save failed")
	}
	if _, err := l.RemoveTenantChecked("gone-2"); err != nil {
		t.Fatal(err)
	}
	if store.wholes != wholes+2 {
		t.Fatal("an erasure after a save that failed did not write the file whole")
	}
	if !ledgerOnFile(t, path).IsAdmitted("stays") || !ledgerOnFile(t, path).IsAdmitted("recorded-after") {
		t.Fatal("the organization's devices were lost")
	}
	// The beginning of a record whose write did not finish stands after the snapshot: written whole.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("0000")); err != nil {
		t.Fatal(err)
	}
	file.Close()
	unfinished := mustReadFile(t, path)
	again := ledgerOnFile(t, path)
	if _, err := again.RemoveTenantChecked("gone-3"); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(unfinished, mustReadFile(t, path)) {
		t.Fatal("an erasure over a file with an unfinished record after its snapshot did not write it whole")
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Rule 1 of an_organization_being_retired.go, act by act: what admits makes the mark new, nothing else does.
func TestEveryActThatAdmitsMakesItsMarkNewAndNothingElse(t *testing.T) {
	l := NewLedger()
	mark := func(id string) string {
		e, _ := l.EntryFor(id)
		return e.Decision
	}
	if _, err := l.Enroll("device", "org", "", rowsNow); err != nil {
		t.Fatal(err)
	}
	made := mark("device")
	if !isMark(made) {
		t.Fatalf("a device made carries no mark: %q", made)
	}
	// In this order: the last one leaves the device disabled.
	for _, c := range []struct {
		what   string
		change func() error
	}{
		{"group", func() error { _, _, err := l.SetGroup("device", "ring", laterThanRows); return err }},
		{"kind", func() error { _, _, err := l.SetKind("device", "service", laterThanRows); return err }},
		{"machine", func() error { return l.RecordReportedMachine("device", "machine-1", laterThanRows) }},
		{"note", func() error { _, err := l.Enroll("device", "org", "a note", laterThanRows); return err }},
		{"device enrolled", func() error { _, err := l.EnrollDeviceForTenant("device", "org", "", "", laterThanRows); return err }},
		{"disabled", func() error { _, err := l.SetEnabledChecked("device", false, laterThanRows); return err }},
	} {
		if err := c.change(); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if mark("device") != made {
			t.Errorf("%s made the mark new; it admits nothing", c.what)
		}
	}
	if _, err := l.SetEnabledChecked("device", true, laterThanRows); err != nil {
		t.Fatal(err)
	}
	enabled := mark("device")
	if enabled == made || !isMark(enabled) {
		t.Error("enabling a device did not make its mark new")
	}
	if _, err := l.RemoveChecked("device", laterThanRows); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.AllowReenrolment("device", "org", laterThanRows); err != nil {
		t.Fatal(err)
	}
	if permitted := mark("device"); permitted == enabled || permitted == made || !isMark(permitted) {
		t.Error("permitting a device to enrol again did not make its mark new")
	}
	if _, err := l.SetEnabledChecked("device", false, laterThanRows); err != nil {
		t.Fatal(err)
	}
	disabled := mark("device")
	if _, err := l.EnrollGroupForTenant("device", "org", "org", "", "", laterThanRows, true); err != nil {
		t.Fatal(err)
	}
	if mark("device") == disabled {
		t.Error("registering a disabled device again, enabled, did not make its mark new")
	}
	// It is the control plane's: stored with the entry, not carried to Edges.
	for _, e := range l.ForTheBundle() {
		if e.Decision != "" {
			t.Fatal("the bundle carries the mark")
		}
	}
	held, _ := l.EntryFor("device")
	raw, _ := json.Marshal(held)
	if back, err := decodeEntryRow("device", raw, enrolledInventoryStateSchemaVersion); err != nil || back.Decision != held.Decision {
		t.Fatalf("the mark is not stored with the entry: %v", err)
	}
	held.Decision = "not-a-mark"
	raw, _ = json.Marshal(held)
	if _, err := decodeEntryRow("device", raw, enrolledInventoryStateSchemaVersion); err == nil {
		t.Fatal("a stored entry with a mark no act makes was read")
	}
}

// A reading of what changed names the devices of its rows, and every device held of an organization it erases.
func TestAReadingOfWhatChangedNamesWhatItBrings(t *testing.T) {
	held := map[string]Entry{
		"a": {Identity: "a", TenantID: "erased"},
		"b": {Identity: "b", TenantID: "erased"},
		"c": {Identity: "c", TenantID: "other"},
	}
	touched := touchedBy([]blobstore.RowChange{
		{TenantID: "erased", Erase: true},
		{Kind: rowEntry, TenantID: "other", ID: "d"},
		{Kind: rowGroup, TenantID: "other", ID: "c"},
	}, held)
	if len(touched) != 3 || !touched["a"] || !touched["b"] || !touched["d"] || touched["c"] {
		t.Fatalf("touched %v", touched)
	}
}
