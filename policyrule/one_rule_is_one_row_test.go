package policyrule

import (
	"context"
	"fmt"
	"runtime"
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
	read     int   // rows handed back by ReadRows or read, in all
}

func newRuleRowsForTest() *rowsForTest {
	return &rowsForTest{records: map[string]blobstore.RowChange{}, changed: map[string]int64{}}
}

func (d *rowsForTest) Load() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.snapshot...), nil
}
func (d *rowsForTest) Save(b []byte) error { return fmt.Errorf("a shared store is not saved whole") }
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

func ruleForTest(tenant, name string) Rule {
	return Rule{TenantID: tenant, Name: name, Plane: PlaneEgress, Status: StatusActive, Source: []string{SubjectAny},
		Destination: []string{SubjectAny}, Action: Action{Access: AccessAllow, Inspection: InspectionBypass}}
}

func openRules(t *testing.T, db *rowsForTest) *Store {
	t.Helper()
	s := NewStore()
	s.KeepNewRulesAsRows()
	if err := s.SetPersister(db); err != nil {
		t.Fatal(err)
	}
	return s
}

func mustStoreRule(t *testing.T, s *Store, r Rule) Rule {
	t.Helper()
	out, err := s.Upsert(r)
	if err != nil {
		t.Fatalf("upsert %s/%s: %v", r.TenantID, r.Name, err)
	}
	return out
}

func TestRulesNeverWrittenAreKeptAsRowsAndAWriteStoresOnlyWhatItChanges(t *testing.T) {
	db := newRuleRowsForTest()
	first := openRules(t, db)
	if got := first.KeptAs(); got != "snapshot" {
		t.Fatalf("before anything is written the rules are reported kept as %q", got)
	}
	for i := 0; i < 200; i++ {
		mustStoreRule(t, first, ruleForTest("org-big", fmt.Sprintf("rule %d", i)))
	}
	if !db.rows || first.KeptAs() != "rows" {
		t.Fatalf("after the first write the rules are kept as %q (rows in force: %v)", first.KeptAs(), db.rows)
	}
	// One more rule: one row stored, nothing read back, whatever the store already holds.
	stored, read := db.stored, db.read
	a := mustStoreRule(t, first, ruleForTest("org-small", "one"))
	if db.stored-stored != 1 || db.read-read != 0 {
		t.Fatalf("one rule stored %d rows and read %d; want 1 and 0", db.stored-stored, db.read-read)
	}
	// A second control plane starts, finds rows, writes; the first learns of exactly that rule.
	second := openRules(t, db)
	if second.KeptAs() != "rows" || len(second.List("org-big", "")) != 200 {
		t.Fatalf("a control plane starting now holds %d rules, kept as %q", len(second.List("org-big", "")), second.KeptAs())
	}
	b := mustStoreRule(t, second, ruleForTest("org-small", "two"))
	if a.ID == b.ID {
		t.Fatalf("two control planes gave two rules the same id %q", a.ID)
	}
	read = db.read
	generation := first.ConfigGeneration()
	if err := first.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if db.read-read != 1 || len(first.List("org-small", "")) != 2 || first.ConfigGeneration() == generation {
		t.Fatalf("catching up read %d rows; the first control plane holds %d rules of the small organization", db.read-read, len(first.List("org-small", "")))
	}
	// Nothing changed: nothing read, and the generation stays.
	read, generation = db.read, first.ConfigGeneration()
	if err := first.RefreshShared(); err != nil || db.read != read || first.ConfigGeneration() != generation {
		t.Fatalf("a refresh with nothing changed read %d rows (err %v)", db.read-read, err)
	}
	// A removal reaches the other control plane.
	if ok, err := second.Delete("org-small", a.ID); err != nil || !ok {
		t.Fatalf("delete: %v %v", ok, err)
	}
	if err := first.RefreshShared(); err != nil || len(first.List("org-small", "")) != 1 {
		t.Fatalf("after a removal elsewhere the first control plane holds %d rules (err %v)", len(first.List("org-small", "")), err)
	}
	// A rule that fails validation stores nothing.
	stored = db.stored
	if _, err := first.Upsert(Rule{TenantID: "org-small"}); err == nil || db.stored != stored {
		t.Fatalf("a rule that is refused stored %d rows (err %v)", db.stored-stored, err)
	}
}

func TestAnErasedOrganizationLeavesNoRuleRowsAndEveryReaderReadsAgain(t *testing.T) {
	db := newRuleRowsForTest()
	first, second := openRules(t, db), openRules(t, db)
	mustStoreRule(t, first, ruleForTest("org-gone", "a"))
	mustStoreRule(t, first, ruleForTest("org-gone", "b"))
	mustStoreRule(t, first, ruleForTest("org-stays", "c"))
	if err := second.RefreshShared(); err != nil || len(second.List("org-gone", "")) != 2 {
		t.Fatalf("the second control plane holds %d (err %v)", len(second.List("org-gone", "")), err)
	}
	if n, err := first.RemoveTenantChecked("org-gone"); err != nil || n != 2 {
		t.Fatalf("erasing removed %d: %v", n, err)
	}
	for k, r := range db.records {
		if r.TenantID == "org-gone" {
			t.Fatalf("a row of the erased organization is still stored: %s", k)
		}
	}
	if err := second.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if len(second.List("org-gone", "")) != 0 || len(second.List("org-stays", "")) != 1 {
		t.Fatalf("after the erasure the other control plane holds %d and %d", len(second.List("org-gone", "")), len(second.List("org-stays", "")))
	}
}

func TestRulesAlreadyKeptAsASnapshotStayOne(t *testing.T) {
	db := newRuleRowsForTest()
	earlier := NewStore() // without the choice
	if err := earlier.SetPersister(db); err != nil {
		t.Fatal(err)
	}
	mustStoreRule(t, earlier, ruleForTest("org", "before"))
	now := openRules(t, db)
	mustStoreRule(t, now, ruleForTest("org", "after"))
	if db.rows || now.KeptAs() != "snapshot" || len(now.List("org", "")) != 2 {
		t.Fatalf("rules that existed as a snapshot: rows=%v kept as %q holding %d", db.rows, now.KeptAs(), len(now.List("org", "")))
	}
}

// A control plane that was already running when another moved the rules to rows writes rows at its next write.
func TestAControlPlaneLearnsAtItsNextWriteThatTheRulesBecameRows(t *testing.T) {
	db := newRuleRowsForTest()
	idle := NewStore() // opened without the choice, so it does not move anything itself
	if err := idle.SetPersister(db); err != nil {
		t.Fatal(err)
	}
	mover := openRules(t, db)
	mustStoreRule(t, mover, ruleForTest("org", "first"))
	mustStoreRule(t, idle, ruleForTest("org", "second"))
	if idle.KeptAs() != "rows" || len(idle.List("org", "")) != 2 {
		t.Fatalf("the control plane that was already running: kept as %q holding %d", idle.KeptAs(), len(idle.List("org", "")))
	}
	if string(db.snapshot) != string(blobstore.KeptAsRowsMarker) {
		t.Fatalf("the snapshot was written over: %q", db.snapshot)
	}
}

// The snapshot is lost and the rows still hold rules: nothing opens it as empty.
func TestALostSnapshotBesideRuleRowsIsNotOpenedAsEmpty(t *testing.T) {
	db := newRuleRowsForTest()
	s := openRules(t, db)
	mustStoreRule(t, s, ruleForTest("org", "kept"))
	db.snapshot, db.rows = []byte(" {} \n"), false
	if err := NewStore().SetPersister(db); err == nil {
		t.Fatal("a control plane started on an empty snapshot with rules held as rows beside it")
	}
	if err := s.RefreshShared(); err == nil {
		t.Fatal("a running control plane took the empty snapshot for no rules")
	}
}

// Found in the review of 2026-11-19: rules this control plane found never written, written since as a snapshot
// by a control plane that keeps them so, were moved to rows by this one's next write.
func TestRulesWrittenAsASnapshotSinceThisPlaneStartedAreNotMoved(t *testing.T) {
	db := newRuleRowsForTest()
	now := openRules(t, db)
	earlier := NewStore() // keeps the rules as a snapshot
	if err := earlier.SetPersister(db); err != nil {
		t.Fatal(err)
	}
	mustStoreRule(t, earlier, ruleForTest("org-a", "first"))
	mustStoreRule(t, now, ruleForTest("org-a", "second"))
	if db.rows || now.KeptAs() != "snapshot" {
		t.Fatalf("rules another control plane had written as a snapshot were moved to rows (kept as %q)", now.KeptAs())
	}
	reader := NewStore()
	if err := reader.SetPersister(db); err != nil {
		t.Fatalf("a control plane that reads the snapshot could not open the rules: %v", err)
	}
	if n := len(reader.List("org-a", "")); n != 2 {
		t.Fatalf("the rules hold %d of org-a's rules", n)
	}
}

// Found in the review of 2026-11-19: one rule of a small organization copied and compared every organization's
// rules under the rules' lock — 290 MB with a hundred thousand rules elsewhere. What one change allocates no
// longer grows with the rules of other organizations.
func TestOneRuleOfASmallOrganizationDoesNotCopyTheOthers(t *testing.T) {
	db := newRuleRowsForTest()
	s := openRules(t, db)
	mustStoreRule(t, s, ruleForTest("org-small", "first"))
	allocated := func() uint64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.TotalAlloc
	}
	measure := func() uint64 {
		before := allocated()
		mustStoreRule(t, s, ruleForTest("org-small", fmt.Sprintf("one more %d", before)))
		return allocated() - before
	}
	small := measure()
	big := make([]Rule, 0, 20000)
	for i := 0; i < 20000; i++ {
		r := ruleForTest("org-big", fmt.Sprintf("rule %d", i))
		r.ID = fmt.Sprintf("big-%05d", i)
		big = append(big, r)
	}
	for _, r := range s.List("org-small", "") {
		big = append(big, r)
	}
	if err := s.ReplaceAll(big); err != nil {
		t.Fatal(err)
	}
	large := measure()
	t.Logf("one rule: %d bytes beside 1 rule elsewhere, %d bytes beside 20,000", small, large)
	if large > small*4+256<<10 {
		t.Fatalf("one rule allocated %d bytes beside 20,000 rules of another organization and %d beside none", large, small)
	}
	if n := len(openRules(t, db).List("org-big", "")); n != 20000 {
		t.Fatalf("a control plane starting now holds %d of the other organization's rules", n)
	}
}

// Found in the review of 2026-11-19: an organization's last rule was deleted and another rule of it stored; a
// standby that read both changes together dropped the organization's map and then wrote into it.
func TestAStandbyReadsTheLastRuleDeletedAndANewOneTogether(t *testing.T) {
	db := newRuleRowsForTest()
	writer := openRules(t, db)
	first := mustStoreRule(t, writer, ruleForTest("org", "first"))
	standby := openRules(t, db)
	if ok, err := writer.Delete("org", first.ID); !ok || err != nil {
		t.Fatalf("delete: %v %v", ok, err)
	}
	want := mustStoreRule(t, writer, ruleForTest("org", "replacement"))
	if err := standby.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := standby.List("org", ""); len(got) != 1 || got[0].ID != want.ID {
		t.Fatalf("the standby holds %d rules", len(got))
	}
}
