package enrolledinventory

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// rowsForTest stands in for the database: one snapshot and the rows beside it, under one lock.
type rowsForTest struct {
	mu       sync.Mutex
	snapshot []byte
	rows     bool
	version  int64
	records  map[string]blobstore.RowChange // tenant/id -> row, with the version in changedAt
	changed  map[string]int64
	meta     []byte
	floor    int64 // versions at or below this cannot be answered by changes (an organization was erased)
	stored   int   // rows handed to UpdateRows, in all
	// failNext makes that many of the next updates fail after their edit ran, as a write whose commit was
	// not confirmed does.
	failNext int
	read     int // rows handed back by ReadRows or read, in all
}

func newLedgerRowsForTest() *rowsForTest {
	return &rowsForTest{records: map[string]blobstore.RowChange{}, changed: map[string]int64{}}
}

func (d *rowsForTest) Load() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.snapshot...), nil
}
func (d *rowsForTest) Save(b []byte) error {
	return d.UpdateContext(context.Background(), func(current []byte) ([]byte, error) {
		if blobstore.IsKeptAsRowsMarker(current) {
			return nil, blobstore.ErrKeptAsRows
		}
		return b, nil
	})
}
func (d *rowsForTest) UpdateContext(_ context.Context, edit func([]byte) ([]byte, error)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var current []byte
	if d.snapshot != nil {
		current = append([]byte(nil), d.snapshot...)
	}
	next, err := edit(current)
	if err != nil {
		return err
	}
	if d.failNext > 0 {
		d.failNext--
		return errors.New("the commit was not confirmed")
	}
	d.snapshot = next
	return nil
}
func (d *rowsForTest) RecordsKeptAsRows(context.Context) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, r := range d.records {
		if !r.Deleted {
			n++
		}
	}
	return n, nil
}
func (d *rowsForTest) RowsVersion(context.Context) (bool, int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rows, d.version, nil
}
func (d *rowsForTest) readLocked(since int64) ([]blobstore.RowChange, []byte, bool) {
	whole := since == 0 || since < d.floor
	var out []blobstore.RowChange
	for k, r := range d.records {
		if whole && r.Deleted {
			continue
		}
		if whole || d.changed[k] > since {
			out = append(out, r)
		}
	}
	d.read += len(out)
	return out, d.meta, whole
}
func (d *rowsForTest) ReadRows(_ context.Context, since int64) ([]blobstore.RowChange, []byte, int64, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.rows {
		return nil, nil, 0, false, blobstore.ErrNotKeptAsRows
	}
	out, meta, whole := d.readLocked(since)
	return out, meta, d.version, whole, nil
}
func (d *rowsForTest) UpdateRows(_ context.Context, edit func(int64, func(int64) ([]blobstore.RowChange, []byte, bool, error)) ([]blobstore.RowChange, []byte, error)) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.rows {
		return 0, blobstore.ErrNotKeptAsRows
	}
	changes, meta, err := edit(d.version, func(since int64) ([]blobstore.RowChange, []byte, bool, error) {
		out, meta, whole := d.readLocked(since)
		return out, meta, whole, nil
	})
	if err != nil {
		return 0, err
	}
	if d.failNext > 0 {
		d.failNext--
		return 0, errors.New("the commit was not confirmed")
	}
	if len(changes) == 0 {
		return d.version, nil
	}
	d.version++
	for _, c := range changes {
		if c.Erase {
			for k, r := range d.records {
				if r.TenantID == c.TenantID {
					delete(d.records, k)
					delete(d.changed, k)
				}
			}
			d.floor = d.version
			continue
		}
		d.stored++
		k := c.TenantID + "/" + c.ID
		d.records[k], d.changed[k] = c, d.version
	}
	d.meta = meta
	return d.version, nil
}
func (d *rowsForTest) Shared() bool { return true }
func (d *rowsForTest) MoveToRows(_ context.Context, convert func([]byte) ([]blobstore.RowChange, []byte, error)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.rows {
		return nil
	}
	rows, meta, err := convert(d.snapshot)
	if err != nil {
		return err
	}
	d.version++
	for _, c := range rows {
		k := c.TenantID + "/" + c.ID
		d.records[k], d.changed[k] = c, d.version
	}
	d.meta, d.rows, d.snapshot = meta, true, append([]byte(nil), blobstore.KeptAsRowsMarker...)
	return nil
}
func (d *rowsForTest) MoveToSnapshot(context.Context, func([]blobstore.RowChange, []byte) ([]byte, error), func([]byte) error) error {
	return fmt.Errorf("not used by these tests")
}

const rowsNow = "2026-01-01T00:00:00Z"

func openLedger(t *testing.T, db *rowsForTest) *Ledger {
	t.Helper()
	l := NewLedger()
	l.KeepNewLedgersAsRows()
	if err := l.SetPersisterChecked(db); err != nil {
		t.Fatal(err)
	}
	return l
}

func enrolOnRows(t *testing.T, l *Ledger, id, tenant string) Entry {
	t.Helper()
	e, err := l.EnrollGroupForTenantContext(context.Background(), id, tenant, tenant, "", "", rowsNow, false)
	if err != nil {
		t.Fatalf("enrol %s for %s: %v", id, tenant, err)
	}
	return e
}

func TestALedgerNeverWrittenIsKeptAsRowsAndAnEnrolmentStoresOneRow(t *testing.T) {
	db := newLedgerRowsForTest()
	first := openLedger(t, db)
	if got := first.KeptAs(); got != "snapshot" {
		t.Fatalf("before anything is written the ledger is reported kept as %q", got)
	}
	for i := 0; i < 300; i++ {
		enrolOnRows(t, first, fmt.Sprintf("device-%03d", i), "org-big")
	}
	if !db.rows || first.KeptAs() != "rows" {
		t.Fatalf("after the first write the ledger is kept as %q (rows in force: %v)", first.KeptAs(), db.rows)
	}
	stored, read := db.stored, db.read
	enrolOnRows(t, first, "one-more", "org-small")
	if db.stored-stored != 1 || db.read-read != 0 {
		t.Fatalf("one enrolment stored %d rows and read %d; want 1 and 0", db.stored-stored, db.read-read)
	}
	// A second control plane starts, finds rows, and writes; the first reads exactly that row.
	second := openLedger(t, db)
	if second.KeptAs() != "rows" || len(second.List()) != 301 {
		t.Fatalf("a control plane starting now holds %d devices, kept as %q", len(second.List()), second.KeptAs())
	}
	enrolOnRows(t, second, "from-second", "org-small")
	read = db.read
	if changed, err := first.ReloadFromStore(); err != nil || !changed || db.read-read != 1 || len(first.List()) != 302 {
		t.Fatalf("catching up: changed=%v err=%v read %d rows, holding %d", changed, err, db.read-read, len(first.List()))
	}
	read = db.read
	if changed, err := first.ReloadFromStore(); err != nil || changed || db.read != read {
		t.Fatalf("a reload with nothing changed: changed=%v err=%v read %d", changed, err, db.read-read)
	}
	// Disabling a device through the other control plane, which is one version behind.
	enrolOnRows(t, second, "later", "org-small")
	if e, err := first.SetEnabledContext(context.Background(), "from-second", "org-small", false, rowsNow); err != nil || e.Enabled {
		t.Fatalf("disable: %+v %v", e, err)
	}
	if _, ok := first.EntryFor("later"); !ok {
		t.Fatal("a write made one version behind did not take what the other control plane had stored")
	}
	if _, err := first.SetEnabledContext(context.Background(), "from-second", "org-other", false, rowsNow); !errors.Is(err, ErrIdentityNotFound) {
		t.Fatalf("disabling another organization's device: %v", err)
	}
	// A removal leaves its record — the mark that the identity was spent — and it is the same everywhere.
	if _, err := second.RemoveCheckedContext(context.Background(), "one-more", "org-small", rowsNow); err != nil {
		t.Fatal(err)
	}
	if _, err := first.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	a, _ := first.EntryFor("one-more")
	b, _ := second.EntryFor("one-more")
	if a != b || first.IsAdmitted("one-more") {
		t.Fatalf("after a removal elsewhere the two control planes hold %+v and %+v", a, b)
	}
	// What is held is what a control plane starting now reads.
	third := openLedger(t, db)
	if len(third.List()) != len(first.List()) {
		t.Fatalf("a control plane starting now holds %d devices, the running one %d", len(third.List()), len(first.List()))
	}
	if _, err := third.ListForPKI(); err != nil {
		t.Fatalf("the population for PKI could not be read from rows: %v", err)
	}
}

func TestAnErasedOrganizationLeavesNoLedgerRowAndItsGroupsGoToo(t *testing.T) {
	db := newLedgerRowsForTest()
	first, second := openLedger(t, db), openLedger(t, db)
	enrolOnRows(t, first, "gone-1", "org-gone")
	enrolOnRows(t, first, "gone-2", "org-gone")
	enrolOnRows(t, first, "stays", "org-stays")
	if _, err := first.CreateGroupContext(context.Background(), "laptops", "org-gone", "", "", rowsNow); err != nil {
		t.Fatal(err)
	}
	if _, err := first.RemoveCheckedContext(context.Background(), "gone-2", "org-gone", rowsNow); err != nil {
		t.Fatal(err)
	}
	if _, err := second.ReloadFromStore(); err != nil || len(second.ListGroups()) != 1 {
		t.Fatalf("the second control plane holds %d groups (%v)", len(second.ListGroups()), err)
	}
	if _, err := first.RemoveTenantContext(context.Background(), "org-gone"); err != nil {
		t.Fatal(err)
	}
	for k, r := range db.records {
		if r.TenantID == "org-gone" {
			t.Fatalf("a row of the erased organization is still stored: %s", k)
		}
	}
	if _, err := second.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if second.CountTenantRecords("org-gone") != 0 || len(second.ListGroups()) != 0 || second.CountTenantRecords("org-stays") != 1 {
		t.Fatalf("after the erasure the other control plane holds %d records and %d groups of it", second.CountTenantRecords("org-gone"), len(second.ListGroups()))
	}
}

func TestALedgerAlreadyKeptAsASnapshotStaysOne(t *testing.T) {
	db := newLedgerRowsForTest()
	earlier := NewLedger() // without the choice
	if err := earlier.SetPersisterChecked(db); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, earlier, "before", "org")
	now := openLedger(t, db)
	enrolOnRows(t, now, "after", "org")
	if db.rows || now.KeptAs() != "snapshot" || len(now.List()) != 2 {
		t.Fatalf("a ledger that existed as a snapshot: rows=%v kept as %q holding %d", db.rows, now.KeptAs(), len(now.List()))
	}
}

// A control plane that was running when another moved the ledger writes rows at its next write, by either of
// the two ways it writes, and never puts a snapshot back over the marker.
func TestAControlPlaneLearnsAtItsNextWriteThatTheLedgerBecameRows(t *testing.T) {
	db := newLedgerRowsForTest()
	idle, saver := NewLedger(), NewLedger()
	for _, l := range []*Ledger{idle, saver} {
		if err := l.SetPersisterChecked(db); err != nil {
			t.Fatal(err)
		}
	}
	mover := openLedger(t, db)
	enrolOnRows(t, mover, "first", "org")
	enrolOnRows(t, idle, "second", "org")
	if idle.KeptAs() != "rows" || len(idle.List()) != 2 {
		t.Fatalf("the control plane that was already running: kept as %q holding %d", idle.KeptAs(), len(idle.List()))
	}
	// The other way of writing: change what is held, then save it.
	if _, err := saver.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if _, err := saver.EnrollDeviceForTenant("third", "org", "", "", rowsNow); err != nil {
		t.Fatal(err)
	}
	if string(db.snapshot) != string(blobstore.KeptAsRowsMarker) {
		t.Fatalf("the snapshot was written over: %q", db.snapshot)
	}
	if got := len(openLedger(t, db).List()); got != 3 {
		t.Fatalf("a control plane starting now holds %d devices, want 3", got)
	}
}

// A device that changes organization leaves one row and arrives in another; every reader ends with one entry.
func TestADeviceThatChangesOrganizationIsReadOnceWhicheverRowComesFirst(t *testing.T) {
	before := map[string]Entry{"d": {Identity: "d", Enabled: true, TenantID: "org-a", DeviceEnrolledAt: rowsNow}}
	after := map[string]Entry{"d": {Identity: "d", Enabled: true, TenantID: "org-b", DeviceEnrolledAt: rowsNow}}
	rows, err := ledgerDifference(before, after, nil, nil)
	if err != nil || len(rows) != 2 {
		t.Fatalf("%d rows (%v), want the row left and the row arrived in", len(rows), err)
	}
	for _, order := range [][]blobstore.RowChange{{rows[0], rows[1]}, {rows[1], rows[0]}} {
		entries := map[string]Entry{"d": before["d"]}
		if _, err := applyLedgerRows(entries, map[string]Group{}, order, nil); err != nil {
			t.Fatal(err)
		}
		if entries["d"] != after["d"] {
			t.Fatalf("read in one order the device is %+v", entries["d"])
		}
	}
}

// The snapshot is lost and the rows still hold devices: no control plane takes the fleet for unenrolled.
func TestALostSnapshotBesideLedgerRowsIsNotOpenedAsEmpty(t *testing.T) {
	db := newLedgerRowsForTest()
	l := openLedger(t, db)
	enrolOnRows(t, l, "kept", "org")
	db.snapshot, db.rows = nil, false
	if err := NewLedger().SetPersisterChecked(db); err == nil {
		t.Fatal("a control plane started on a missing snapshot with devices held as rows beside it")
	}
	if _, err := l.ReloadFromStore(); err == nil {
		t.Fatal("a running control plane took the missing snapshot for an empty ledger")
	}
}

// A row that does not pass the check an entry of a snapshot passes is not taken.
func TestAStoredRowIsCheckedAsAnEntryOfASnapshotIs(t *testing.T) {
	for name, row := range map[string]blobstore.RowChange{
		"an unknown field":     {Kind: rowEntry, TenantID: "org", ID: "d", Record: []byte(`{"identity":"d","enabled":true,"tenant_id":"org","surprise":1}`)},
		"filed under another":  {Kind: rowEntry, TenantID: "org", ID: "d", Record: []byte(`{"identity":"d","enabled":true,"tenant_id":"other"}`)},
		"another identity":     {Kind: rowEntry, TenantID: "org", ID: "d", Record: []byte(`{"identity":"e","enabled":true,"tenant_id":"org"}`)},
		"removed and enabled":  {Kind: rowEntry, TenantID: "org", ID: "d", Record: []byte(`{"identity":"d","enabled":true,"tenant_id":"org","removed_at":"x"}`)},
		"a kind not known":     {Kind: "something", TenantID: "org", ID: "d", Record: []byte(`{}`)},
		"a group with no name": {Kind: rowGroup, TenantID: "org", ID: "g", Record: []byte(`{"id":"g","tenant_id":"org","name":" "}`)},
	} {
		if _, err := applyLedgerRows(map[string]Entry{}, map[string]Group{}, []blobstore.RowChange{row}, nil); err == nil {
			t.Errorf("%s: the row was taken", name)
		}
	}
	if _, err := applyLedgerRows(map[string]Entry{}, map[string]Group{}, nil, []byte(`{"schema_version":"enrolled_inventory_state.v1"}`)); err == nil {
		t.Error("rows said to be of an earlier form were taken")
	}
}

// A retirement whose write was not confirmed keeps the devices disabled here. Its retry must write that, and a
// control plane reading the rows afresh must find them disabled: the retry used to compare against the copy
// held here, find nothing to change, and answer success with the rows still enabled.
func TestARetirementRetriedAfterAnUnconfirmedWriteReachesTheRows(t *testing.T) {
	db := newLedgerRowsForTest()
	first := openLedger(t, db)
	enrolOnRows(t, first, "retiring-1", "org-retiring")
	enrolOnRows(t, first, "retiring-2", "org-retiring")
	enrolOnRows(t, first, "stays", "org-stays")
	db.failNext = 1
	if _, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err == nil {
		t.Fatal("a retirement whose write failed was reported done")
	}
	if first.IsAdmitted("retiring-1") {
		t.Fatal("the failed retirement did not keep the device disabled here")
	}
	if n, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err != nil || n != 2 {
		t.Fatalf("the retry: n=%d err=%v", n, err)
	}
	fresh := openLedger(t, db)
	for _, id := range []string{"retiring-1", "retiring-2"} {
		if fresh.IsAdmitted(id) {
			t.Errorf("%s is admitted by a control plane reading the rows after the retry succeeded", id)
		}
	}
	if !fresh.IsAdmitted("stays") {
		t.Error("another organization's device was retired")
	}
}

// The same for a change made in place whose save failed: the next change writes it too.
func TestAChangeAfterAFailedSaveWritesWhatTheSaveMissed(t *testing.T) {
	db := newLedgerRowsForTest()
	first := openLedger(t, db)
	enrolOnRows(t, first, "a", "org-a")
	enrolOnRows(t, first, "b", "org-a")
	db.failNext = 1
	if _, err := first.SetEnabledContext(context.Background(), "a", "org-a", false, rowsNow); err == nil {
		t.Fatal("a disable whose write failed was reported done")
	}
	if _, err := first.SetEnabledContext(context.Background(), "a", "org-a", false, rowsNow); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if fresh := openLedger(t, db); fresh.IsAdmitted("a") || !fresh.IsAdmitted("b") {
		t.Errorf("after the retry a fresh reader admits a=%v b=%v", fresh.IsAdmitted("a"), fresh.IsAdmitted("b"))
	}
}

// Found in the review of 2026-11-19: the last group of an organization was deleted the ordinary way, which
// leaves a row noting the deletion with the organization's and the group's names. The erasure that followed
// held nothing of the organization, succeeded, and left that row.
func TestAnErasureRemovesTheRowOfAGroupDeletedBeforeIt(t *testing.T) {
	db := newLedgerRowsForTest()
	l := openLedger(t, db)
	enrolOnRows(t, l, "stays", "org-stays")
	group, err := l.CreateGroupContext(context.Background(), "laptops", "org-gone", "", "", rowsNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.DeleteGroupContext(context.Background(), group.ID, "org-gone", false); err != nil {
		t.Fatal(err)
	}
	named := func() int {
		n := 0
		for _, r := range db.records {
			if r.TenantID == "org-gone" {
				n++
			}
		}
		return n
	}
	if named() == 0 {
		t.Fatal("the premise: a deleted group leaves a row naming its organization")
	}
	if _, err := l.RemoveTenantContext(context.Background(), "org-gone"); err != nil {
		t.Fatal(err)
	}
	if n := named(); n != 0 {
		t.Fatalf("%d rows naming the erased organization remain", n)
	}
	if !openLedger(t, db).IsAdmitted("stays") {
		t.Fatal("another organization's device went with the erasure")
	}
}

// Found in the review of 2026-11-19: after a retirement whose write failed, another organization's write that
// succeeded replaced the held copy with the rows, and the retired device was admitted again on this control
// plane. The restriction holds across other writes and reloads until the retirement is written.
func TestAnUnwrittenRetirementHoldsAcrossAnotherOrganizationsWrite(t *testing.T) {
	db := newLedgerRowsForTest()
	first := openLedger(t, db)
	enrolOnRows(t, first, "retiring", "org-retiring")
	enrolOnRows(t, first, "other-1", "org-other")
	db.failNext = 1
	if _, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err == nil {
		t.Fatal("a retirement whose write failed was reported done")
	}
	enrolOnRows(t, first, "other-2", "org-other")
	if first.IsAdmitted("retiring") {
		t.Fatal("another organization's write admitted the retired device again")
	}
	if _, err := first.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if first.IsAdmitted("retiring") {
		t.Fatal("a reload admitted the retired device again")
	}
	if _, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if fresh := openLedger(t, db); fresh.IsAdmitted("retiring") || !fresh.IsAdmitted("other-2") {
		t.Fatalf("after the retry a fresh reader admits retiring=%v other-2=%v", fresh.IsAdmitted("retiring"), fresh.IsAdmitted("other-2"))
	}
	if len(first.retiring) != 0 || first.rowsUnconfirmed {
		t.Fatal("the restriction is still held after it was written")
	}
}

// Found in the third review of 2026-11-19, in PostgreSQL 18: after a retirement whose write failed, another
// control plane wrote; this one read that change starting from what it held — the device disabled — took that
// for the store's, and forgot the restriction. The retry then found nothing to write and answered "1 retired",
// and a control plane opened afterwards admitted the device.
func TestAnUnwrittenRetirementSurvivesReadingAnotherControlPlanesChange(t *testing.T) {
	db := newLedgerRowsForTest()
	first := openLedger(t, db)
	enrolOnRows(t, first, "retiring", "org-retiring")
	enrolOnRows(t, first, "other-1", "org-other")
	second := openLedger(t, db)
	db.failNext = 1
	if _, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err == nil {
		t.Fatal("a retirement whose write failed was reported done")
	}
	if _, err := second.CreateGroupContext(context.Background(), "laptops", "org-other", "", "", rowsNow); err != nil {
		t.Fatal(err)
	}
	if changed, err := first.ReloadFromStore(); err != nil || !changed {
		t.Fatalf("reading the other control plane's change: changed=%v err=%v", changed, err)
	}
	if first.IsAdmitted("retiring") {
		t.Fatal("reading another control plane's change admitted the retired device again")
	}
	if n, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err != nil || n != 1 {
		t.Fatalf("the retry: n=%d err=%v", n, err)
	}
	if fresh := openLedger(t, db); fresh.IsAdmitted("retiring") {
		t.Fatal("after the retry answered done, a control plane opened now admits the device")
	}
	if len(first.retiring) != 0 {
		t.Fatal("the restriction is still held after it was written")
	}
}

// Found in the same review: a ledger kept as a snapshot — which an existing deployment's stays — had no such
// holding at all, and an unrelated write by the same control plane admitted the device again.
func TestAnUnwrittenRetirementHoldsInALedgerKeptAsASnapshot(t *testing.T) {
	db := newLedgerRowsForTest()
	open := func() *Ledger {
		l := NewLedger() // not told to keep new ledgers as rows: a snapshot
		if err := l.SetPersisterChecked(db); err != nil {
			t.Fatal(err)
		}
		return l
	}
	first := open()
	enrolOnRows(t, first, "retiring", "org-retiring")
	enrolOnRows(t, first, "other-1", "org-other")
	if first.KeptAs() != "snapshot" || db.rows {
		t.Fatalf("the premise: the ledger is kept as %q", first.KeptAs())
	}
	db.failNext = 1
	if _, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err == nil {
		t.Fatal("a retirement whose write failed was reported done")
	}
	if _, err := first.CreateGroupContext(context.Background(), "laptops", "org-other", "", "", rowsNow); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, first, "other-2", "org-other")
	if first.IsAdmitted("retiring") {
		t.Fatal("an unrelated write admitted the retired device again")
	}
	if _, err := first.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if first.IsAdmitted("retiring") {
		t.Fatal("a reload admitted the retired device again")
	}
	if open().IsAdmitted("retiring") == false {
		t.Fatal("the premise: the store does not hold the retirement yet")
	}
	if n, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err != nil || n != 1 {
		t.Fatalf("the retry: n=%d err=%v", n, err)
	}
	if fresh := open(); fresh.IsAdmitted("retiring") || !fresh.IsAdmitted("other-2") {
		t.Fatalf("after the retry a fresh reader admits retiring=%v other-2=%v", fresh.IsAdmitted("retiring"), fresh.IsAdmitted("other-2"))
	}
	if len(first.retiring) != 0 {
		t.Fatal("the restriction is still held after it was written")
	}
}

// Found in the fourth review of 2026-11-19, in PostgreSQL 18.7, for both forms: a device enrolled through another
// control plane a moment before was read by the retirement here, the write failed, and this control plane —
// which had never held that device — admitted it after reading the store.
func TestAnUnwrittenRetirementRestrictsWhatItReadNotWhatWasHeld(t *testing.T) {
	for _, asRows := range []bool{true, false} {
		db := newLedgerRowsForTest()
		open := func() *Ledger {
			l := NewLedger()
			if asRows {
				l.KeepNewLedgersAsRows()
			}
			if err := l.SetPersisterChecked(db); err != nil {
				t.Fatal(err)
			}
			return l
		}
		first := open()
		enrolOnRows(t, first, "known", "org-retiring")
		enrolOnRows(t, first, "stays", "org-other")
		second := open()
		enrolOnRows(t, second, "enrolled-elsewhere", "org-retiring") // the first has not read this
		db.failNext = 1
		if _, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err == nil {
			t.Fatal("a retirement whose write failed was reported done")
		}
		for _, when := range []string{"at once", "after reading the store"} {
			for _, id := range []string{"known", "enrolled-elsewhere"} {
				if first.IsAdmitted(id) {
					t.Fatalf("rows=%v, %s: %s is admitted after the retirement that read it failed to be written", asRows, when, id)
				}
			}
			if _, err := first.ReloadFromStore(); err != nil {
				t.Fatal(err)
			}
		}
		// An ordinary "enable" of such a device is not answered "enabled" while this control plane refuses it.
		if e, err := first.SetEnabledContext(context.Background(), "enrolled-elsewhere", "org-retiring", true, rowsNow); !errors.Is(err, ErrOrganizationBeingRetired) {
			t.Fatalf("rows=%v: enabling a device whose retirement is not written answered %+v, %v", asRows, e, err)
		}
		if n, err := first.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err != nil || n != 2 {
			t.Fatalf("rows=%v: the retry: n=%d err=%v", asRows, n, err)
		}
		if fresh := open(); fresh.IsAdmitted("known") || fresh.IsAdmitted("enrolled-elsewhere") || !fresh.IsAdmitted("stays") {
			t.Fatalf("rows=%v: after the retry a fresh reader admits known=%v elsewhere=%v stays=%v", asRows, fresh.IsAdmitted("known"), fresh.IsAdmitted("enrolled-elsewhere"), fresh.IsAdmitted("stays"))
		}
		if len(first.retiring) != 0 {
			t.Fatalf("rows=%v: restrictions are still held after they were written", asRows)
		}
	}
}

// fileForTest is a store that is one file, not shared, whose next saves can be made to fail.
type fileForTest struct {
	data     []byte
	failNext int
	// landsAnyway makes a save that reports failure reach the store all the same.
	landsAnyway bool
}

func (f *fileForTest) Load() ([]byte, error) { return append([]byte(nil), f.data...), nil }
func (f *fileForTest) Save(b []byte) error {
	if f.failNext > 0 {
		f.failNext--
		if f.landsAnyway {
			f.data = append([]byte(nil), b...)
		}
		return errors.New("no space left on device")
	}
	f.data = append([]byte(nil), b...)
	return nil
}

// Found in the same review: a ledger kept in a file refused the device after a retirement whose save failed, and
// admitted it again when the same process read the file.
func TestAnUnwrittenRetirementHoldsInALedgerKeptInAFile(t *testing.T) {
	file := &fileForTest{}
	open := func() *Ledger {
		l := NewLedger()
		if err := l.SetPersisterChecked(file); err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := open()
	if _, err := l.EnrollGroupForTenant("retiring", "org-retiring", "org-retiring", "", "", rowsNow, false); err != nil {
		t.Fatal(err)
	}
	if _, err := l.EnrollGroupForTenant("stays", "org-other", "org-other", "", "", rowsNow, false); err != nil {
		t.Fatal(err)
	}
	file.failNext = 1
	if _, err := l.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err == nil {
		t.Fatal("a retirement whose save failed was reported done")
	}
	if _, err := l.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if l.IsAdmitted("retiring") {
		t.Fatal("reading the file admitted the retired device again")
	}
	if !open().IsAdmitted("retiring") {
		t.Fatal("the premise: the file does not hold the retirement yet")
	}
	if n, err := l.RetireTenantContext(context.Background(), "org-retiring", rowsNow); err != nil || n != 1 {
		t.Fatalf("the retry: n=%d err=%v", n, err)
	}
	if fresh := open(); fresh.IsAdmitted("retiring") || !fresh.IsAdmitted("stays") {
		t.Fatalf("after the retry a fresh reader admits retiring=%v stays=%v", fresh.IsAdmitted("retiring"), fresh.IsAdmitted("stays"))
	}
	if len(l.retiring) != 0 {
		t.Fatal("the restriction is still held after it was written")
	}
}

// Found in the fifth review of 2026-11-19, in PostgreSQL 18.7, for both forms. This control plane held device X
// enabled; another removed X and enrolled Y for the same organization; the retirement here read X removed and Y
// enabled, and its write failed. X — which nothing had to change — was admitted here. And while the retirement
// was not written, a device the other control plane enrolled again could not be disabled here ("not found"),
// and an ordinary edit of a device was answered "done" while this control plane went on refusing it.
func TestAnOrganizationBeingRetiredIsRefusedWhateverElseHappensToItsDevices(t *testing.T) {
	for _, asRows := range []bool{true, false} {
		db := newLedgerRowsForTest()
		open := func() *Ledger {
			l := NewLedger()
			if asRows {
				l.KeepNewLedgersAsRows()
			}
			if err := l.SetPersisterChecked(db); err != nil {
				t.Fatal(err)
			}
			return l
		}
		ctx := context.Background()
		first := open()
		enrolOnRows(t, first, "x", "org-retiring")
		enrolOnRows(t, first, "stays", "org-other")
		second := open()
		if _, err := second.RemoveCheckedContext(ctx, "x", "org-retiring", rowsNow); err != nil {
			t.Fatal(err)
		}
		enrolOnRows(t, second, "y", "org-retiring")
		if !first.IsAdmitted("x") {
			t.Fatalf("rows=%v: the premise: this control plane still holds x enabled", asRows)
		}
		db.failNext = 1
		if _, err := first.RetireTenantContext(ctx, "org-retiring", rowsNow); err == nil {
			t.Fatal("a retirement whose write failed was reported done")
		}
		for _, id := range []string{"x", "y"} {
			if first.IsAdmitted(id) {
				t.Fatalf("rows=%v: %s is admitted at once after the failed retirement", asRows, id)
			}
		}
		// The other control plane registers a device of the organization after the failure. That is a decision
		// newer than the retirement, made elsewhere: it is followed here as everywhere (seventh review). What
		// the retirement read stays refused, and every ordinary change to the organization made here is refused
		// with the reason until the retirement is retried.
		enrolOnRows(t, second, "z", "org-retiring")
		if _, err := first.ReloadFromStore(); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"x", "y"} {
			if first.IsAdmitted(id) {
				t.Fatalf("rows=%v: %s is admitted after reading the store", asRows, id)
			}
		}
		if !first.IsAdmitted("z") || !open().IsAdmitted("z") {
			t.Fatalf("rows=%v: a device registered elsewhere after the failure is not followed", asRows)
		}
		if _, err := first.SetEnabledContext(ctx, "z", "org-retiring", false, rowsNow); !errors.Is(err, ErrOrganizationBeingRetired) {
			t.Fatalf("rows=%v: disabling a device of the organization answered %v", asRows, err)
		}
		if _, err := first.EnrollGroupForTenantContext(ctx, "y", "org-retiring", "org-retiring", "", "a note", rowsNow, false); !errors.Is(err, ErrOrganizationBeingRetired) {
			t.Fatalf("rows=%v: editing a device of the organization answered %v", asRows, err)
		}
		// Another organization is not in the way.
		enrolOnRows(t, first, "stays-2", "org-other")
		if n, err := first.RetireTenantContext(ctx, "org-retiring", rowsNow); err != nil || n == 0 {
			t.Fatalf("rows=%v: the retry: n=%d err=%v", asRows, n, err)
		}
		fresh := open()
		for _, id := range []string{"x", "y", "z"} {
			if fresh.IsAdmitted(id) || first.IsAdmitted(id) {
				t.Fatalf("rows=%v: %s is admitted after the retirement was written", asRows, id)
			}
		}
		if !fresh.IsAdmitted("stays") || !fresh.IsAdmitted("stays-2") || len(first.retiring) != 0 {
			t.Fatalf("rows=%v: another organization's devices were touched, or the organization is still noted as being retired", asRows)
		}
	}
}
