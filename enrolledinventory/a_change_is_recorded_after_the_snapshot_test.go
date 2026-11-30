package enrolledinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
)

func ledgerOnFile(t *testing.T, path string) *Ledger {
	t.Helper()
	l := NewLedger()
	if err := l.SetPersisterChecked(blobstore.NewSnapshotAndChangesFile(path)); err != nil {
		t.Fatal(err)
	}
	return l
}

func enrolAtTheDoor(t *testing.T, l *Ledger, id string) {
	t.Helper()
	if _, err := l.EnrollGroupForTenant(id, "org", "org", "", "", rowsNow, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.EnrollDeviceForTenantWithMachine(id, "org", "", "", rowsNow, "machine-of-"+id); err != nil {
		t.Fatal(err)
	}
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}

// onlyTheLedgerFile fails if anything but the ledger's file and its lock stands in its directory.
func onlyTheLedgerFile(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if name := e.Name(); name != filepath.Base(path) && name != filepath.Base(path)+".lock" {
			t.Fatalf("%q stands beside the ledger's file", name)
		}
	}
}

// The measured defect: one enrolment encoded and wrote every device. With fifty thousand devices the snapshot is
// not written again for one more — a line is added after it — and a process starting afterwards holds exactly
// what the first one held.
func TestAnEnrolmentOnAFileKeptLedgerDoesNotWriteEveryDeviceAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	first := ledgerOnFile(t, path)
	seed := make([]Entry, 0, 50000)
	for i := 0; i < 50000; i++ {
		seed = append(seed, Entry{Identity: fmt.Sprintf("fleet-%06d", i), Enabled: true, TenantID: "org", Note: "LAPTOP", EnrolledAt: rowsNow})
	}
	first.ReplaceAll(seed, rowsNow)
	whole, err := os.ReadFile(path)
	if err != nil || len(whole) < 1<<20 {
		t.Fatalf("the ledger was not written whole once: %d bytes (%v)", len(whole), err)
	}
	began := time.Now()
	for i := 0; i < 20; i++ {
		enrolAtTheDoor(t, first, fmt.Sprintf("new-%02d", i))
	}
	each := time.Since(began) / 20
	after, _ := os.ReadFile(path)
	if len(after) <= len(whole) || len(after)-len(whole) > 40*1024 || !bytes.Equal(whole, after[:len(whole)]) {
		t.Fatalf("twenty enrolments made a file of %d bytes into one of %d, or changed what was already in it", len(whole), len(after))
	}
	t.Logf("one enrolment beside a ledger of 50,000: %v, and %d bytes added for twenty", each, len(after)-len(whole))
	// A removal and a disabling are changes too, and a save that changes nothing writes nothing.
	if _, err := first.RemoveChecked("new-00", rowsNow); err != nil {
		t.Fatal(err)
	}
	if _, err := first.SetEnabledChecked("new-01", false, rowsNow); err != nil {
		t.Fatal(err)
	}
	size := fileSize(t, path)
	first.ReplaceAll(first.Authoritative(), rowsNow)
	if fileSize(t, path) != size {
		t.Fatal("a save that changed nothing wrote something")
	}
	second := ledgerOnFile(t, path)
	if a, b := first.Authoritative(), second.Authoritative(); len(a) != len(b) || len(b) != 50020 {
		t.Fatalf("the first process holds %d records and one starting now %d", len(a), len(b))
	}
	for _, id := range []string{"new-00", "new-01", "new-19", "fleet-000007"} {
		a, _ := first.EntryFor(id)
		b, ok := second.EntryFor(id)
		if !ok || a != b {
			t.Fatalf("%s is %+v in the first process and %+v in one starting now", id, a, b)
		}
	}
	if err := second.WouldRefuseEnrolment("new-19", "org", "another-machine"); err == nil {
		t.Fatal("a device recorded as enrolled only by a line after the snapshot could be enrolled again after a restart")
	}
	onlyTheLedgerFile(t, path)
}

func TestTheWholeIsWrittenWhenEnoughChangesStandAfterTheSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := ledgerOnFile(t, path)
	for i := 0; i < ledgerChangesBeforeWhole/2+40; i++ { // two changes for each device
		enrolAtTheDoor(t, l, fmt.Sprintf("d-%05d", i))
	}
	journal := l.persister.(blobstore.ChangeJournal)
	if count, _ := journal.ChangesRecorded(); count == 0 || count > 100 {
		t.Fatalf("%d changes stand after the snapshot when it should have been written whole once", count)
	}
	if got := len(ledgerOnFile(t, path).Authoritative()); got != ledgerChangesBeforeWhole/2+40 {
		t.Fatalf("a process starting now holds %d devices", got)
	}
}

// What a start reads from the end of the file: the beginning of a line never finished is not a change, and a
// complete line that does not check is damage — refused, kept, and not written over by the process that could
// not read it.
func TestTheEndOfTheLedgersFileIsReadAsItWasWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := ledgerOnFile(t, path)
	for i := 0; i < 5; i++ {
		enrolAtTheDoor(t, l, fmt.Sprintf("d-%d", i))
	}
	whole, _ := os.ReadFile(path)
	if err := os.WriteFile(path, whole[:len(whole)-25], 0o600); err != nil {
		t.Fatal(err)
	}
	cut := ledgerOnFile(t, path)
	if e, ok := cut.EntryFor("d-3"); !ok || e.DeviceEnrolledAt == "" {
		t.Fatal("a whole change before the one cut short was not read")
	}
	if e, _ := cut.EntryFor("d-4"); e.DeviceEnrolledAt != "" {
		t.Fatal("a change cut short was taken")
	}
	enrolAtTheDoor(t, cut, "after-the-cut")
	if e, ok := ledgerOnFile(t, path).EntryFor("after-the-cut"); !ok || e.DeviceEnrolledAt == "" {
		t.Fatal("a change recorded after a cut one was not read back")
	}
	whole, _ = os.ReadFile(path)
	damaged := append([]byte(nil), whole...)
	damaged[len(damaged)-200] ^= 0x01 // inside a complete line
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	refused := NewLedger()
	if err := refused.SetPersisterChecked(blobstore.NewSnapshotAndChangesFile(path)); err == nil {
		t.Fatal("a ledger whose file does not check was opened")
	}
	if _, err := refused.EnrollGroupForTenant("x", "org", "org", "", "", rowsNow, false); err == nil {
		t.Fatal("a process that could not read the ledger wrote to it")
	}
	if kept, _ := os.ReadFile(path); !bytes.Equal(kept, damaged) {
		t.Fatal("a file that does not check was changed")
	}
}

// Third to fifth reviews, with a real ledger: one device enabled, then all of them written whole as disabled
// again. Whatever the whole write is, a start reads what the running process holds.
func TestAWholeWriteLeavesWhatTheLedgerHolds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := ledgerOnFile(t, path)
	all := make([]Entry, 0, ledgerRowsInOneChangeAtMost+2)
	for i := 0; i < ledgerRowsInOneChangeAtMost+2; i++ {
		all = append(all, Entry{Identity: fmt.Sprintf("device-%05d", i), Enabled: false, TenantID: "org", EnrolledAt: rowsNow})
	}
	l.ReplaceAll(all, rowsNow)
	enabled := append([]Entry(nil), all...)
	enabled[7].Enabled = true
	l.ReplaceAll(enabled, rowsNow) // one row differs: one line
	if !ledgerOnFile(t, path).IsAdmitted("device-00007") {
		t.Fatal("the premise: enabling one device is recorded")
	}
	for i := range enabled {
		enabled[i].Enabled = true
	}
	l.ReplaceAll(enabled, rowsNow) // every row differs: the whole
	l.ReplaceAll(all, rowsNow)     // and back
	started := ledgerOnFile(t, path)
	for _, id := range []string{"device-00007", "device-00000", fmt.Sprintf("device-%05d", ledgerRowsInOneChangeAtMost+1)} {
		if started.IsAdmitted(id) || l.IsAdmitted(id) {
			t.Fatalf("%s is admitted after every device was disabled again", id)
		}
	}
	onlyTheLedgerFile(t, path)
}

// Two processes on one path: the second to write is refused, whichever way it writes, and what the first wrote
// stays (first review of 2026-11-19).
func TestAnotherProcesssLedgerIsNotWrittenOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	a := ledgerOnFile(t, path)
	enrolAtTheDoor(t, a, "first")
	b := ledgerOnFile(t, path)
	enrolAtTheDoor(t, b, "by-b")
	if _, err := a.EnrollGroupForTenant("by-a", "org", "org", "", "", rowsNow, false); err == nil {
		t.Fatal("a process recorded a change after another process had recorded one in the same file")
	}
	many := make([]Entry, 0, ledgerRowsInOneChangeAtMost+10)
	for i := 0; i < ledgerRowsInOneChangeAtMost+10; i++ {
		many = append(many, Entry{Identity: fmt.Sprintf("many-%05d", i), Enabled: true, TenantID: "org"})
	}
	a.ReplaceAll(many, rowsNow) // the whole, over what the other recorded: refused
	if e, ok := ledgerOnFile(t, path).EntryFor("by-b"); !ok || e.DeviceEnrolledAt == "" {
		t.Fatal("what the other process recorded was lost")
	}
}

// failingFile is the ledger's file store with its next writes made to fail, as a disk does: nothing reaches
// the file, and the caller is told.
type failingFile struct {
	*blobstore.SnapshotAndChangesFile
	failNext      int
	wholes, lines int
	// failMarked fails a line before anything of it reached the file.
	failMarked bool
}

func (f *failingFile) AppendChange(change []byte) error {
	if f.failNext > 0 {
		f.failNext--
		if f.failMarked {
			return fmt.Errorf("open: no such file or directory: %w", blobstore.ErrWriteNotCommitted)
		}
		return errors.New("input/output error")
	}
	f.lines++
	return f.SnapshotAndChangesFile.AppendChange(change)
}
func (f *failingFile) Save(data []byte) error {
	if f.failNext > 0 {
		f.failNext--
		return errors.New("input/output error")
	}
	f.wholes++
	return f.SnapshotAndChangesFile.Save(data)
}

// After a save that failed, what the store holds is not known to the ledger, and the next save writes the whole
// from what is held. Nothing is read back to repair what is held.
func TestAfterASaveThatFailedTheWholeIsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	store := &failingFile{SnapshotAndChangesFile: blobstore.NewSnapshotAndChangesFile(path)}
	l := NewLedger()
	if err := l.SetPersisterChecked(store); err != nil {
		t.Fatal(err)
	}
	enrolAtTheDoor(t, l, "x")
	enrolAtTheDoor(t, l, "y")
	wholes, lines := store.wholes, store.lines
	store.failNext = 1 // the line, whose outcome is not known: no whole follows it (twelfth review)
	if _, err := l.SetEnabledChecked("x", false, rowsNow); err == nil {
		t.Fatal("a change that could not be saved was answered done")
	}
	if !l.IsAdmitted("x") {
		t.Fatal("a change that was not saved is in force in the process that was told so")
	}
	if _, err := l.SetEnabledChecked("y", false, rowsNow); err != nil {
		t.Fatalf("the next change: %v", err)
	}
	if store.wholes != wholes+1 || store.lines != lines {
		t.Fatalf("after a failed save the next one wrote %d wholes and %d lines; want the whole, once", store.wholes-wholes, store.lines-lines)
	}
	if _, err := l.SetEnabledChecked("x", false, rowsNow); err != nil {
		t.Fatal(err)
	}
	if store.lines != lines+1 {
		t.Fatal("after the whole was written, a change was not recorded as one line again")
	}
	if fresh := ledgerOnFile(t, path); fresh.IsAdmitted("x") || fresh.IsAdmitted("y") {
		t.Fatalf("a start admits x=%v y=%v", fresh.IsAdmitted("x"), fresh.IsAdmitted("y"))
	}
}

// Sixth review of 2026-11-19. Writer A's change to device X failed. Writer B then disabled X, which a third
// reader confirmed. A's next change — to another device, Y — was answered done and X was enabled again on
// disk. A's next write is refused, and what B wrote stays.
func TestAWriteAfterAFailedOneDoesNotUndoAnotherProcesssChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	store := &failingFile{SnapshotAndChangesFile: blobstore.NewSnapshotAndChangesFile(path)}
	a := NewLedger()
	if err := a.SetPersisterChecked(store); err != nil {
		t.Fatal(err)
	}
	enrolAtTheDoor(t, a, "x")
	enrolAtTheDoor(t, a, "y")
	store.failNext = 1
	if _, err := a.SetEnabledChecked("x", false, rowsNow); err == nil {
		t.Fatal("the premise: A's change to x failed")
	}
	b := ledgerOnFile(t, path)
	if _, err := b.SetEnabledChecked("x", false, rowsNow); err != nil {
		t.Fatal(err)
	}
	if ledgerOnFile(t, path).IsAdmitted("x") {
		t.Fatal("the premise: a third reader finds x disabled")
	}
	if _, err := a.SetEnabledChecked("y", false, rowsNow); !errors.Is(err, blobstore.ErrConcurrentWriter) {
		t.Fatalf("A's change to y over B's change to x: %v", err)
	}
	fresh := ledgerOnFile(t, path)
	if fresh.IsAdmitted("x") {
		t.Fatal("B's confirmed disable of x was undone on disk")
	}
	if !fresh.IsAdmitted("y") {
		t.Fatal("A's refused change to y is on disk")
	}
}

// The file is read by more than the ledger — a start seeds from it and a move to a shared database carries it
// across — and each of them gets the whole ledger, not the snapshot alone.
func TestTheWholeLedgerIsReadFromTheBytesOfItsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := ledgerOnFile(t, path)
	enrolAtTheDoor(t, l, "x")
	enrolAtTheDoor(t, l, "y")
	if _, err := l.SetEnabledChecked("x", false, rowsNow); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	whole, err := SnapshotOfFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	var read struct {
		Entries map[string]Entry `json:"entries"`
	}
	if err := json.Unmarshal(whole, &read); err != nil {
		t.Fatalf("the whole ledger is not one snapshot: %v", err)
	}
	if e, ok := read.Entries["x"]; !ok || e.Enabled || !read.Entries["y"].Enabled || read.Entries["y"].DeviceEnrolledAt == "" {
		t.Fatalf("the whole ledger read from the file's bytes is %+v", read.Entries)
	}
	// It is what a ledger opened on a store holding it reads.
	other := &fileForTest{data: whole}
	from := NewLedger()
	if err := from.SetPersisterChecked(other); err != nil || from.IsAdmitted("x") || !from.IsAdmitted("y") {
		t.Fatalf("a ledger opened on that snapshot: %v", err)
	}
	// A ledger as earlier releases wrote it, and no bytes, are returned as they are.
	for _, plain := range []string{`{"schema_version":"enrolled_inventory_state.v2","entries":{}}`, ``} {
		if got, err := SnapshotOfFile([]byte(plain)); err != nil || string(got) != plain {
			t.Fatalf("%q was returned as %q (%v)", plain, got, err)
		}
	}
	// Anything else is not a ledger (seventh review: a file whose first line was damaged was carried into the
	// shared database as "an earlier release's ledger"). The list a start seeds from reads its own shape itself.
	magic := append([]byte(nil), raw...)
	magic[0] ^= 0x01
	for what, other := range map[string][]byte{"a damaged first line": magic, "a list in another shape": []byte(`{"enrolled_identities":["a","b"]}`)} {
		if _, err := SnapshotOfFile(other); err == nil {
			t.Fatalf("%s was returned as a ledger", what)
		}
	}
	damaged := append([]byte(nil), raw...)
	damaged[len(damaged)-10] ^= 0x01
	if _, err := SnapshotOfFile(damaged); err == nil {
		t.Fatal("a file that does not check was read")
	}
}

// A ledger file an earlier release wrote — the snapshot alone — is read, and written in this form at the first
// save.
func TestALedgerFileOfAnEarlierReleaseIsReadAndWrittenInThisForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	earlier := NewLedger()
	if err := earlier.SetPersisterChecked(blobstore.NewSingleWriterFilePersister(blobstore.FilePersister{Path: path})); err != nil {
		t.Fatal(err)
	}
	enrolAtTheDoor(t, earlier, "from-before")
	now := ledgerOnFile(t, path)
	if e, ok := now.EntryFor("from-before"); !ok || e.DeviceEnrolledAt == "" {
		t.Fatal("an earlier release's ledger was not read")
	}
	enrolAtTheDoor(t, now, "since")
	enrolAtTheDoor(t, now, "and-another")
	fresh := ledgerOnFile(t, path)
	for _, id := range []string{"from-before", "since", "and-another"} {
		if e, ok := fresh.EntryFor(id); !ok || e.DeviceEnrolledAt == "" {
			t.Fatalf("%s is not in the ledger a start reads", id)
		}
	}
	if journal := now.persister.(blobstore.ChangeJournal); func() bool { n, _ := journal.ChangesRecorded(); return n == 0 }() {
		t.Fatal("after the first whole write, changes are not recorded as lines")
	}
}

// Seventh review: an erasure recorded as one more change left the erased organization's devices — their notes —
// in the snapshot and the changes before it, and a retry, finding nothing to remove, wrote nothing. An erasure
// writes the whole, which holds only what is held, and so does its retry.
func TestAnErasureLeavesNothingOfTheOrganizationInTheFile(t *testing.T) {
	ctx := context.Background()
	const note = "a-note-only-this-device-has"
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := ledgerOnFile(t, path)
	if _, err := l.EnrollGroupForTenant("erased-device", "erased", "erased", "", note, rowsNow, false); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, l, "stays", "other")
	if _, err := l.RetireTenantContext(ctx, "erased", rowsNow); err != nil {
		t.Fatal(err)
	}
	if _, err := l.RemoveTenantContext(ctx, "erased"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); bytes.Contains(raw, []byte(note)) {
		t.Fatal("the erased organization's device is still in the file")
	}
	// A file that still names it in the changes after its snapshot — as an erasure recorded as one more change
	// left it — and a retry of the erasure that finds nothing held.
	store := blobstore.NewSnapshotAndChangesFile(path)
	if _, _, err := store.LoadWithChanges(); err != nil {
		t.Fatal(err)
	}
	record, _ := json.Marshal(Entry{Identity: "erased-device", TenantID: "erased", Note: note, Enabled: false, RemovedAt: rowsNow})
	for _, row := range []blobstore.RowChange{
		{Kind: rowEntry, TenantID: "erased", ID: "erased-device", Record: record},
		{Kind: rowEntry, TenantID: "erased", ID: "erased-device", Deleted: true},
	} {
		change, _ := json.Marshal(ledgerChange{Format: ledgerChangeRecordFormat, Rows: []blobstore.RowChange{row}})
		if err := store.AppendChange(change); err != nil {
			t.Fatal(err)
		}
	}
	again := ledgerOnFile(t, path)
	if again.CountTenantRecords("erased") != 0 {
		t.Fatal("the premise: the ledger holds nothing of the organization")
	}
	if _, err := again.RemoveTenantContext(ctx, "erased"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); bytes.Contains(raw, []byte(note)) {
		t.Fatal("a retried erasure left the organization's device in the file")
	}
	if !ledgerOnFile(t, path).IsAdmitted("stays") {
		t.Fatal("another organization's device was lost")
	}
}

// Seventh review: SetStatePath kept the file as one JSON document after the Edge had stopped doing so. Pointed at
// the Edge's file it read nothing and left the seed in force. It reads the Edge's form, and an earlier release's.
func TestSetStatePathReadsTheFileTheEdgeKeeps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	edge := ledgerOnFile(t, path)
	enrolOnRows(t, edge, "disabled-since", "org")
	enrolOnRows(t, edge, "enrolled-since", "org")
	if _, err := edge.SetEnabledChecked("disabled-since", false, rowsNow); err != nil {
		t.Fatal(err)
	}
	if n, _ := edge.persister.(blobstore.ChangeJournal).ChangesRecorded(); n == 0 {
		t.Fatal("the premise: changes stand after the snapshot")
	}
	l := NewLedger()
	l.SeedFromStatic(map[string]struct{}{"disabled-since": {}}, rowsNow)
	l.SetStatePath(path)
	if l.IsAdmitted("disabled-since") || !l.IsRefused("disabled-since") || !l.IsAdmitted("enrolled-since") {
		t.Fatal("SetStatePath did not read the ledger the Edge keeps")
	}
	// A file an earlier release wrote: the snapshot alone.
	earlier := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	old := NewLedger()
	if err := old.SetPersisterChecked(blobstore.FilePersister{Path: earlier}); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, old, "from-before", "org")
	l = NewLedger()
	l.SetStatePath(earlier)
	if !l.IsAdmitted("from-before") {
		t.Fatal("SetStatePath did not read a file an earlier release wrote")
	}
	enrolOnRows(t, l, "after", "org")
	if again := ledgerOnFile(t, earlier); !again.IsAdmitted("from-before") || !again.IsAdmitted("after") {
		t.Fatal("the file was not carried into this form")
	}
}

// Seventh review: an Edge that could not read its ledger's file wrote nothing to it — and so refused the control
// plane's list as well, and a device disabled there stayed admitted here. It holds and enforces what the control
// plane sends, and writes nothing.
func TestAnEdgeThatCouldNotReadItsLedgerStillFollowsTheControlPlane(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	edge := ledgerOnFile(t, path)
	enrolOnRows(t, edge, "device", "org")
	raw, _ := os.ReadFile(path)
	raw[len(raw)-2] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	l := NewLedger()
	l.SeedFromStatic(map[string]struct{}{"device": {}}, rowsNow)
	if err := l.SetPersisterChecked(blobstore.NewSnapshotAndChangesFile(path)); err == nil {
		t.Fatal("the premise: the file cannot be read")
	}
	if !l.IsAdmitted("device") {
		t.Fatal("the premise: the seed admits the device")
	}
	if err := l.MergeAuthoritative([]Entry{{Identity: "device", TenantID: "org", Enabled: false, UpdatedAt: rowsNow}}, rowsNow); err != nil {
		t.Fatalf("the control plane's list was refused: %v", err)
	}
	if l.IsAdmitted("device") {
		t.Fatal("a device the control plane disabled is admitted")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, raw) {
		t.Fatal("the file that could not be read was written")
	}
}
