package enrolledinventory

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// These are the conditions the sixth review of 2026-11-19 found. Each asks the question the door asks — IsRefused,
// "known and not admitted" — because a device this control plane has not heard of is not refused by "not
// admitted", and that difference is what the review found.

func sharedLedgers(t *testing.T, asRows bool) (*rowsForTest, func() *Ledger) {
	t.Helper()
	db := newLedgerRowsForTest()
	return db, func() *Ledger {
		l := NewLedger()
		if asRows {
			l.KeepNewLedgersAsRows()
		}
		if err := l.SetPersisterChecked(db); err != nil {
			t.Fatal(err)
		}
		return l
	}
}

// A retirement whose write failed read, under the store's lock, a device another control plane had enrolled a
// moment before and one that had since come to this organization from another. Neither was known that way to
// the control plane that ran it; both are refused at its door at once, without it reading the store again.
func TestWhatAFailedRetirementReadIsRefusedAtTheDoor(t *testing.T) {
	for _, asRows := range []bool{true, false} {
		db, open := sharedLedgers(t, asRows)
		ctx := context.Background()
		a := open()
		enrolOnRows(t, a, "previous-owner-device", "prior")
		enrolOnRows(t, a, "known-retiring-device", "scheduled")
		enrolOnRows(t, a, "other-device", "other")
		b := open()
		if _, err := b.RemoveTenantContext(ctx, "prior"); err != nil {
			t.Fatal(err)
		}
		enrolOnRows(t, b, "previous-owner-device", "scheduled")
		enrolOnRows(t, b, "recent-device", "scheduled")
		if a.IsRefused("recent-device") || a.IsRefused("previous-owner-device") {
			t.Fatalf("rows=%v: the premise: the first control plane has not read the other's writes", asRows)
		}
		db.failNext = 1
		if _, err := a.RetireTenantContext(ctx, "scheduled", rowsNow); err == nil {
			t.Fatal("a retirement whose write failed was reported done")
		}
		retiring := []string{"known-retiring-device", "recent-device", "previous-owner-device"}
		for _, id := range retiring {
			if !a.IsRefused(id) {
				e, held := a.EntryFor(id)
				t.Errorf("rows=%v: %s, read by the retirement, is not refused at the door (held=%v as %q)", asRows, id, held, e.TenantID)
			}
		}
		if a.IsRefused("other-device") || !a.IsAdmitted("other-device") {
			t.Errorf("rows=%v: another organization's device is refused", asRows)
		}
		if _, err := a.ReloadFromStore(); err != nil {
			t.Fatal(err)
		}
		for _, id := range retiring {
			if !a.IsRefused(id) {
				t.Errorf("rows=%v: %s is not refused after the store was read again", asRows, id)
			}
		}
		if _, _, err := a.AllowReenrolmentContext(ctx, "recent-device", "scheduled", rowsNow); !errors.Is(err, ErrOrganizationBeingRetired) {
			t.Fatalf("rows=%v: permitting a device of the organization to enrol again answered %v", asRows, err)
		}
		if _, err := a.RetireTenantContext(ctx, "scheduled", rowsNow); err != nil {
			t.Fatalf("rows=%v: the retry: %v", asRows, err)
		}
		fresh := open()
		for _, id := range retiring {
			if !fresh.IsRefused(id) {
				t.Errorf("rows=%v: %s is not refused by a control plane opened after the retirement was written", asRows, id)
			}
		}
		if !fresh.IsAdmitted("other-device") {
			t.Errorf("rows=%v: another organization's device changed", asRows)
		}
		// Once the retirement is written the organization is not being retired any more, and the named act that
		// lets one device enrol again is open as it always is.
		if _, _, err := a.AllowReenrolmentContext(ctx, "recent-device", "scheduled", rowsNow); err != nil {
			t.Fatalf("rows=%v: permitting re-enrolment after the retirement was written: %v", asRows, err)
		}
		if !open().IsAdmitted("recent-device") {
			t.Fatalf("rows=%v: the device permitted to enrol again is not admitted", asRows)
		}
	}
}

// An administrator of another organization is answered as always about a device they may not see, whatever is
// happening to the organization that owns it: asking first whether the owner is being retired told them that it
// was, and that the device existed.
func TestAnotherOrganizationIsNotToldThatOneIsBeingRetired(t *testing.T) {
	answers := func(l *Ledger) []error {
		ctx := context.Background()
		_, _, reenrol := l.AllowReenrolmentContext(ctx, "device", "other", rowsNow)
		_, enable := l.SetEnabledContext(ctx, "device", "other", true, rowsNow)
		_, enrol := l.EnrollGroupForTenantContext(ctx, "device", "other", "other", "", "a note", rowsNow, false)
		_, _, group := l.SetGroupContext(ctx, "device", "other", "laptops", rowsNow)
		_, _, kind := l.SetKindContext(ctx, "device", "other", KindService, rowsNow)
		machine := l.RecordReportedMachineContext(ctx, "device", "other", "machine-1", rowsNow)
		return []error{reenrol, enable, enrol, group, kind, machine}
	}
	check := func(t *testing.T, name string, l *Ledger, fail func()) {
		t.Helper()
		before := answers(l)
		for i, err := range before {
			if err == nil || errors.Is(err, ErrOrganizationBeingRetired) {
				t.Fatalf("%s: the premise: question %d is refused for its own reason, got %v", name, i, err)
			}
		}
		fail()
		if _, err := l.RetireTenantContext(context.Background(), "owner", rowsNow); err == nil {
			t.Fatalf("%s: the premise: the retirement failed", name)
		}
		for i, err := range answers(l) {
			if errors.Is(err, ErrOrganizationBeingRetired) || (err == nil) != (before[i] == nil) || err.Error() != before[i].Error() {
				t.Errorf("%s: question %d was answered %v before the retirement and %v during it", name, i, before[i], err)
			}
		}
		// The owner is told.
		if _, _, err := l.AllowReenrolmentContext(context.Background(), "device", "owner", rowsNow); !errors.Is(err, ErrOrganizationBeingRetired) {
			t.Errorf("%s: the owner's own request was answered %v", name, err)
		}
	}
	for _, asRows := range []bool{true, false} {
		db, open := sharedLedgers(t, asRows)
		l := open()
		enrolOnRows(t, l, "device", "owner")
		check(t, map[bool]string{true: "rows", false: "snapshot"}[asRows], l, func() { db.failNext = 1 })
	}
	file := &fileForTest{}
	l := NewLedger()
	if err := l.SetPersisterChecked(file); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, l, "device", "owner")
	check(t, "file", l, func() { file.failNext = 1 })
}

// A ledger kept in a file answers the owner's ordinary changes with the same refusal a shared one does — not
// "not found", which is how a device of such an organization looks here — and a registration it refused leaves
// nothing behind: it used to leave the name as a removed device, which the next save of another organization
// wrote to the file, and which then refused that name's first registration anywhere.
func TestAnOrganizationBeingRetiredInALedgerKeptInAFile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	store := &failingFile{SnapshotAndChangesFile: blobstore.NewSnapshotAndChangesFile(path)}
	a := NewLedger()
	if err := a.SetPersisterChecked(store); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, a, "known", "scheduled")
	store.failNext = 1 // the line, whose outcome is not known: no whole follows it (twelfth review)
	if _, err := a.RetireTenantContext(ctx, "scheduled", rowsNow); err == nil {
		t.Fatal("a retirement whose save failed was reported done")
	}
	if !a.IsRefused("known") {
		t.Fatal("the device is not refused after the failed retirement")
	}
	for what, err := range map[string]error{
		"disabling a device":           second(a.SetEnabledContext(ctx, "known", "scheduled", false, rowsNow)),
		"enabling a device":            second(a.SetEnabledContext(ctx, "known", "scheduled", true, rowsNow)),
		"editing a device's note":      second(a.EnrollGroupForTenantContext(ctx, "known", "scheduled", "scheduled", "", "a note", rowsNow, false)),
		"registering a new device":     second(a.EnrollGroupForTenantContext(ctx, "unused", "scheduled", "scheduled", "", "", rowsNow, false)),
		"permitting re-enrolment":      third(a.AllowReenrolmentContext(ctx, "known", "scheduled", rowsNow)),
		"a device enrolling":           third(a.EnrollDeviceForTenantWithMachine("unused-2", "scheduled", "", "", rowsNow, "machine-2")),
		"asking before it enrols":      a.WouldRefuseEnrolment("unused-3", "scheduled", "machine-3"),
		"a report of an enrolment":     second(a.RecordEnrolmentReportContext(ctx, "unused-4", "scheduled", "", "", "machine-4", rowsNow, MadeUnder{})),
		"assigning a device's group":   third(a.SetGroupContext(ctx, "known", "scheduled", "laptops", rowsNow)),
		"recording a device's machine": a.RecordReportedMachineContext(ctx, "known", "scheduled", "machine-1", rowsNow),
	} {
		if !errors.Is(err, ErrOrganizationBeingRetired) {
			t.Errorf("%s in an organization being retired answered %v", what, err)
		}
	}
	for _, id := range []string{"unused", "unused-2", "unused-3", "unused-4"} {
		if e, held := a.EntryFor(id); held {
			t.Errorf("the refused registration of %s left %+v", id, e)
		}
	}
	// Another organization saves; nothing of the refused registrations reaches the file, and a start can
	// register those names for another organization.
	enrolOnRows(t, a, "unrelated", "other")
	fresh := ledgerOnFile(t, path)
	for _, id := range []string{"unused", "unused-2", "unused-3", "unused-4"} {
		if e, held := fresh.EntryFor(id); held {
			t.Errorf("a save of another organization wrote the refused registration of %s to the file: %+v", id, e)
		}
	}
	if _, err := fresh.EnrollGroupForTenantContext(ctx, "unused", "intended", "intended", "", "", rowsNow, false); err != nil {
		t.Errorf("the first registration of a name whose registration was once refused: %v", err)
	}
}

func second[T any](_ T, err error) error        { return err }
func third[A, B any](_ A, _ B, err error) error { return err }

// alternatingStore is a shared snapshot whose writes fail every other time, after their change was calculated.
type alternatingStore struct {
	mu         sync.Mutex
	row        []byte
	alternate  bool
	writes     int
	failedLast bool
	// yield gives other writers a turn between the change being calculated and the write being answered.
	yield bool
	// before is called as each write begins, which is under the lock of the ledger that makes it.
	before func()
}

func (p *alternatingStore) Load() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]byte(nil), p.row...), nil
}
func (p *alternatingStore) Save(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.row = append([]byte(nil), b...)
	return nil
}
func (p *alternatingStore) UpdateContext(_ context.Context, edit func([]byte) ([]byte, error)) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.before != nil {
		p.before()
	}
	next, err := edit(p.row)
	if err != nil {
		return err
	}
	if p.alternate {
		if p.yield {
			time.Sleep(50 * time.Microsecond)
		}
		p.writes++
		if p.failedLast = p.writes%2 != 0; p.failedLast {
			return errors.New("an interrupted write")
		}
	}
	p.row = append([]byte(nil), next...)
	return nil
}

// Many retirements of one organization at once, on a store whose writes fail every other time: the last write
// succeeds, so the retirement is written — and the organization is not left noted as being retired by one of
// the writes that failed before it and finished here after it.
func TestRetirementsOfOneOrganizationAtOnceLeaveWhatTheLastWriteDecided(t *testing.T) {
	const writers = 32
	for round := 0; round < 400; round++ {
		store := &alternatingStore{yield: round >= 200}
		l := NewLedger()
		if err := l.SetPersisterChecked(store); err != nil {
			t.Fatal(err)
		}
		enrolOnRows(t, l, "device", "org")
		store.alternate = true
		// As each write begins — under this ledger's lock — what is noted is what the write before it decided:
		// the organization is being retired after a write that failed while the store held its device not yet
		// retired, and is not after one that succeeded, nor after one that failed and found it retired already.
		late := 0
		store.before = func() {
			if store.writes == 0 {
				return
			}
			f, err := decodeInventorySnapshot(store.row)
			if err != nil {
				t.Error(err)
				return
			}
			if (len(l.retiring) > 0) != !f.Entries["device"].isRetired() {
				late++
			}
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		done := make(chan error, writers)
		for i := 0; i < writers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := l.RetireTenantContext(context.Background(), "org", rowsNow)
				done <- err
			}()
		}
		close(start)
		wg.Wait()
		close(done)
		succeeded := 0
		for err := range done {
			if err == nil {
				succeeded++
			}
		}
		if store.writes != writers || succeeded != writers/2 || store.failedLast {
			t.Fatalf("round %d: the premise: %d writes, %d succeeded, the last failed=%v", round, store.writes, succeeded, store.failedLast)
		}
		if late != 0 {
			t.Fatalf("round %d: %d writes began before what the write before them decided had been noted", round, late)
		}
		store.before = nil
		l.mu.Lock()
		noted := len(l.retiring)
		l.mu.Unlock()
		if noted != 0 {
			t.Fatalf("round %d: the last write succeeded and the organization is still noted as being retired", round)
		}
		store.alternate = false
		if _, _, err := l.AllowReenrolmentContext(context.Background(), "device", "org", rowsNow); err != nil {
			t.Fatalf("round %d: permitting re-enrolment after the retirement was written: %v", round, err)
		}
	}
}

// Two organizations retired at once on a ledger kept in a file (fifth review: the race detector found the two
// reading and writing one field).
func TestTwoOrganizationsRetiredAtOnceOnAFile(t *testing.T) {
	file := &fileForTest{}
	l := NewLedger()
	if err := l.SetPersisterChecked(file); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, l, "device-a", "org-a")
	enrolOnRows(t, l, "device-b", "org-b")
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, org := range []string{"org-a", "org-b"} {
		wg.Add(1)
		go func(org string) {
			defer wg.Done()
			<-start
			for i := 0; i < 20; i++ {
				if _, err := l.RetireTenantContext(context.Background(), org, rowsNow); err != nil {
					t.Errorf("retiring %s: %v", org, err)
				}
			}
		}(org)
	}
	close(start)
	wg.Wait()
	if !l.IsRefused("device-a") || !l.IsRefused("device-b") {
		t.Fatal("a retired organization's device is not refused")
	}
}

// A retirement that failed here and was then written by another control plane: this one sees it the next time it
// reads the whole of the store, and is not left answering "being retired" about an organization whose
// retirement is written. It still does while the store holds anything of the organization left to retire.
func TestAnOrganizationWhoseRetirementAnotherControlPlaneWroteIsNotBeingRetiredHere(t *testing.T) {
	for _, asRows := range []bool{true, false} {
		db, open := sharedLedgers(t, asRows)
		ctx := context.Background()
		a := open()
		enrolOnRows(t, a, "device", "org")
		enrolOnRows(t, a, "other", "other-org")
		b := open()
		db.failNext = 1
		if _, err := a.RetireTenantContext(ctx, "org", rowsNow); err == nil {
			t.Fatal("the premise: the retirement failed here")
		}
		// An unrelated write by the other control plane changes nothing about that.
		enrolOnRows(t, b, "other-2", "other-org")
		if _, _, err := a.AllowReenrolmentContext(ctx, "device", "org", rowsNow); !errors.Is(err, ErrOrganizationBeingRetired) {
			t.Fatalf("rows=%v: while the store still holds the device enabled: %v", asRows, err)
		}
		if !a.IsRefused("device") {
			t.Fatalf("rows=%v: the device is not refused while its organization is being retired", asRows)
		}
		// The other control plane writes the retirement.
		if _, err := b.RetireTenantContext(ctx, "org", rowsNow); err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.AllowReenrolmentContext(ctx, "device", "org", rowsNow); err != nil {
			t.Fatalf("rows=%v: after another control plane wrote the retirement, this one answered %v", asRows, err)
		}
		a.mu.Lock()
		noted := len(a.retiring)
		a.mu.Unlock()
		if noted != 0 {
			t.Fatalf("rows=%v: the organization is still noted as being retired", asRows)
		}
		if !open().IsAdmitted("device") {
			t.Fatalf("rows=%v: the device permitted to enrol again is not admitted", asRows)
		}
	}
	// A ledger in a file whose failed save reached the file after all: the next reading of the file finds the
	// retirement written.
	file := &fileForTest{}
	l := NewLedger()
	if err := l.SetPersisterChecked(file); err != nil {
		t.Fatal(err)
	}
	enrolOnRows(t, l, "device", "org")
	file.failNext, file.landsAnyway = 1, true
	if _, err := l.RetireTenantContext(context.Background(), "org", rowsNow); err == nil {
		t.Fatal("the premise: the save was reported failed")
	}
	if _, err := l.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if len(l.retiring) != 0 || !l.IsRefused("device") {
		t.Fatalf("after reading a file that holds the retirement: still noted=%v, refused=%v", len(l.retiring) != 0, l.IsRefused("device"))
	}
}
