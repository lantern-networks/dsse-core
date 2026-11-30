package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// Found in the review of 2026-11-19, in PostgreSQL 18. A running control plane had read the catalog never
// written; its rows were restored beside it without moving the snapshot's number. The move to rows saw them and
// refused, and the registration went on to the snapshot as though nothing had been found; told then to keep the
// catalog as a snapshot, the control plane removed what had been restored.
func TestRowsRestoredBesideACatalogARunningPlaneReadEmptyAreKept(t *testing.T) {
	ctx := context.Background()
	for _, newAsRows := range []bool{true, false} {
		db := stateRowTablesForTest(t)
		if _, err := db.Exec(`INSERT INTO cp_state_blobs (store_key, payload, updated_at) VALUES ('asset_catalog','{}',now())`); err != nil {
			t.Fatal(err)
		}
		running := assetcatalog.NewStore()
		if newAsRows {
			running.KeepNewCatalogsAsRows()
		}
		if err := running.SetPersister(postgresBlobPersister{db: db, key: "asset_catalog"}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO cp_state_row_stores (store_key, authority, version, floor) VALUES ('asset_catalog','snapshot',5,1)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version) VALUES
			('asset_catalog','endpoint','tenant_one','ep-1','{"id":"ep-1","tenant_id":"tenant_one","alias":"db","kind":"network","source":"manual"}',5),
			('asset_catalog','alias','tenant_one','db','"ep-1"',5)`); err != nil {
			t.Fatal(err)
		}
		if _, err := running.UpsertEndpointContext(ctx, assetcatalog.Endpoint{TenantID: "tenant_x", Alias: "new", Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: "10.0.0.2"}); err == nil {
			t.Fatalf("new as rows %v: a registration was written over a catalog whose rows had been restored", newAsRows)
		}
		_ = running.KeepAsSnapshot(ctx)
		if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='asset_catalog' AND NOT deleted`); got != 2 {
			t.Fatalf("new as rows %v: %d of the 2 restored rows remain", newAsRows, got)
		}
		var payload []byte
		if err := db.QueryRow(`SELECT payload FROM cp_state_blobs WHERE store_key='asset_catalog'`).Scan(&payload); err != nil || !snapshotNeverWritten(payload) {
			t.Fatalf("new as rows %v: a snapshot was written over the restored rows: %q (%v)", newAsRows, payload, err)
		}
	}
}

// Found in the same review: the database was restored to an earlier, consistent moment while a control plane
// ran. It held version 4 and the store said 3; it went on admitting a device that a control plane opened
// afterwards refused.
func TestAControlPlaneAheadOfARestoredDatabaseReadsItAgain(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	const now = "2026-01-01T00:00:00Z"
	open := func() *enrolledinventory.Ledger {
		l := enrolledinventory.NewLedger()
		l.KeepNewLedgersAsRows()
		if err := l.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
			t.Fatal(err)
		}
		return l
	}
	running := open()
	for i := 0; i < 3; i++ {
		if _, err := running.EnrollGroupForTenantContext(ctx, fmt.Sprintf("device-%d", i), "tenant_x", "tenant_x", "", "", now, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := running.SetEnabledContext(ctx, "device-0", "tenant_x", false, now); err != nil {
		t.Fatal(err)
	}
	// The moment before device-0 was disabled, as a restore would bring back: its row and the store's version.
	held := countOf(t, db, `SELECT version FROM cp_state_row_stores WHERE store_key='enrolled_inventory'`)
	if _, err := db.Exec(`UPDATE cp_state_rows SET record = jsonb_set(record, '{enabled}', 'true'), version = $1 - 1
		WHERE store_key='enrolled_inventory' AND id='device-0'`, held); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE cp_state_row_stores SET version = $1 - 1 WHERE store_key='enrolled_inventory'`, held); err != nil {
		t.Fatal(err)
	}
	fresh := open()
	if !fresh.IsAdmitted("device-0") {
		t.Fatal("the premise: the restored database admits device-0")
	}
	if _, err := running.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if running.IsAdmitted("device-0") != fresh.IsAdmitted("device-0") {
		t.Fatalf("after the restore the running control plane admits device-0: %v, one opened now: %v", running.IsAdmitted("device-0"), fresh.IsAdmitted("device-0"))
	}
	// And a write by the running one starts from what the database holds.
	if _, err := running.EnrollGroupForTenantContext(ctx, "device-9", "tenant_x", "tenant_x", "", "", now, false); err != nil {
		t.Fatal(err)
	}
	if again := open(); again.IsAdmitted("device-0") != running.IsAdmitted("device-0") || !again.IsAdmitted("device-9") {
		t.Fatal("after a write the running control plane and one opened now disagree")
	}
}

// Found in the re-review of 2026-11-19: the same restore beside an empty snapshot written with space around it.
// Whether the snapshot was ever written was decided by the length of its bytes, and a padded empty object was
// taken for a written catalog.
func TestRowsRestoredBesideAPaddedEmptySnapshotAreKept(t *testing.T) {
	ctx := context.Background()
	db := stateRowTablesForTest(t)
	if _, err := db.Exec(`INSERT INTO cp_state_blobs (store_key, payload, updated_at) VALUES ('asset_catalog',$1,now())`, []byte(strings.Repeat(" ", 64)+"{}")); err != nil {
		t.Fatal(err)
	}
	running := catalogOn(t, db)
	if _, err := db.Exec(`INSERT INTO cp_state_row_stores (store_key, authority, version, floor) VALUES ('asset_catalog','snapshot',5,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version) VALUES
		('asset_catalog','endpoint','restored','ep-1','{"id":"ep-1","tenant_id":"restored","alias":"prior","kind":"network","source":"manual","address":"10.0.0.8"}',5)`); err != nil {
		t.Fatal(err)
	}
	if _, err := running.UpsertEndpointContext(ctx, assetcatalog.Endpoint{TenantID: "other", Alias: "current", Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: "10.0.0.9"}); err == nil {
		t.Fatal("a registration was written over a padded empty snapshot with restored rows beside it")
	}
	_ = running.KeepAsSnapshot(ctx)
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='asset_catalog' AND NOT deleted`); got != 1 {
		t.Fatalf("%d of the 1 restored row remain", got)
	}
}

// Found in the same review: erasing an organization that has no row left — a retry — moved the start of the
// history, and every other control plane read every record of every organization again.
func TestAnErasureThatRemovesNothingDoesNotMakeEveryoneReadEverything(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	const now = "2026-01-01T00:00:00Z"
	l := enrolledinventory.NewLedger()
	l.KeepNewLedgersAsRows()
	if err := l.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"tenant_gone", "tenant_stays"} {
		if _, err := l.EnrollGroupForTenantContext(ctx, "device-of-"+org, org, org, "", "", now, false); err != nil {
			t.Fatal(err)
		}
	}
	floor := func() int {
		return countOf(t, db, `SELECT floor FROM cp_state_row_stores WHERE store_key='enrolled_inventory'`)
	}
	if _, err := l.RemoveTenantContext(ctx, "tenant_gone"); err != nil {
		t.Fatal(err)
	}
	after := floor()
	if after == 0 {
		t.Fatal("the premise: an erasure that removed rows moves the start of the history")
	}
	if _, err := l.RemoveTenantContext(ctx, "tenant_gone"); err != nil {
		t.Fatal(err)
	}
	if got := floor(); got != after {
		t.Fatalf("an erasure that removed nothing moved the start of the history from %d to %d", after, got)
	}
}

// refuseWritesTo makes every write to a table fail until the function returned is called, so that a write can
// fail after its edit ran, as a commit that is not confirmed does.
func refuseWritesTo(t *testing.T, db *sql.DB, table string) func() {
	t.Helper()
	for _, statement := range []string{
		`CREATE OR REPLACE FUNCTION review_refuse_write() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'the write is refused for a test'; END $$ LANGUAGE plpgsql`,
		// UPDATE only on the snapshot's table: its write first inserts a placeholder that already exists, and a
		// refusal there comes before the edit, which is another case.
		`CREATE TRIGGER review_refuse_write BEFORE ` + map[bool]string{true: "UPDATE", false: "INSERT OR UPDATE"}[table == "cp_state_blobs"] + ` ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION review_refuse_write()`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	allow := func() { _, _ = db.Exec(`DROP TRIGGER IF EXISTS review_refuse_write ON ` + table) }
	t.Cleanup(allow)
	return allow
}

// Found in the third review of 2026-11-19, in PostgreSQL 18, for a ledger kept as rows and for one kept as a
// snapshot: after a retirement whose write failed, a write by another control plane (rows) or an unrelated
// write by the same one (snapshot) made the retry write nothing or admitted the device again.
func TestAnUnwrittenRetirementIsHeldAndThenWrittenInTheDatabase(t *testing.T) {
	ctx := context.Background()
	const now = "2026-01-01T00:00:00Z"
	for form, table := range map[string]string{"rows": "cp_state_rows", "snapshot": "cp_state_blobs"} {
		db := stateRowTablesForTest(t)
		open := func() *enrolledinventory.Ledger {
			l := enrolledinventory.NewLedger()
			if form == "rows" {
				l.KeepNewLedgersAsRows()
			}
			if err := l.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
				t.Fatal(err)
			}
			return l
		}
		first := open()
		for id, org := range map[string]string{"retiring": "tenant_retiring", "other-1": "tenant_other"} {
			if _, err := first.EnrollGroupForTenantContext(ctx, id, org, org, "", "", now, false); err != nil {
				t.Fatal(err)
			}
		}
		if first.KeptAs() != form {
			t.Fatalf("the premise: the ledger is kept as %q, not %q", first.KeptAs(), form)
		}
		second := open()
		// A device of the same organization enrolled through the other control plane, which the first has not
		// read (fourth review of 2026-11-19: the retirement read it, and it was admitted here afterwards).
		if _, err := second.EnrollGroupForTenantContext(ctx, "enrolled-elsewhere", "tenant_retiring", "tenant_retiring", "", "", now, false); err != nil {
			t.Fatal(err)
		}
		allow := refuseWritesTo(t, db, table)
		if _, err := first.RetireTenantContext(ctx, "tenant_retiring", now); err == nil {
			t.Fatalf("%s: a retirement whose write failed was reported done", form)
		}
		allow()
		if first.IsAdmitted("retiring") || first.IsAdmitted("enrolled-elsewhere") {
			t.Fatalf("%s: the failed retirement did not keep the devices disabled here (%v, %v)", form, first.IsAdmitted("retiring"), first.IsAdmitted("enrolled-elsewhere"))
		}
		if _, err := first.SetEnabledContext(ctx, "enrolled-elsewhere", "tenant_retiring", true, now); err == nil {
			t.Fatalf("%s: enabling a device whose retirement is not written was answered done", form)
		}
		// Another control plane writes, and so does this one, for another organization.
		if _, err := second.CreateGroupContext(ctx, "laptops", "tenant_other", "", "", now); err != nil {
			t.Fatal(err)
		}
		if _, err := first.ReloadFromStore(); err != nil {
			t.Fatal(err)
		}
		if _, err := first.EnrollGroupForTenantContext(ctx, "other-2", "tenant_other", "tenant_other", "", "", now, false); err != nil {
			t.Fatal(err)
		}
		if first.IsAdmitted("retiring") || first.IsAdmitted("enrolled-elsewhere") {
			t.Fatalf("%s: other writes admitted a retired device again (%v, %v)", form, first.IsAdmitted("retiring"), first.IsAdmitted("enrolled-elsewhere"))
		}
		if !open().IsAdmitted("retiring") {
			t.Fatalf("%s: the premise: the database does not hold the retirement yet", form)
		}
		if n, err := first.RetireTenantContext(ctx, "tenant_retiring", now); err != nil || n != 2 {
			t.Fatalf("%s: the retry: n=%d err=%v", form, n, err)
		}
		if _, err := second.ReloadFromStore(); err != nil {
			t.Fatal(err)
		}
		if fresh := open(); fresh.IsAdmitted("retiring") || fresh.IsAdmitted("enrolled-elsewhere") || second.IsAdmitted("retiring") || second.IsAdmitted("enrolled-elsewhere") || first.IsAdmitted("retiring") || !fresh.IsAdmitted("other-2") {
			t.Fatalf("%s: after the retry: first %v, standby %v, opened now %v", form, first.IsAdmitted("retiring"), second.IsAdmitted("retiring"), fresh.IsAdmitted("retiring"))
		}
	}
}

// Found in the fifth review of 2026-11-19, in PostgreSQL 18.7, for both forms: this control plane held X enabled;
// another removed X and enrolled Y for the same organization; the retirement here read that and its write
// failed. X was admitted here; a device enrolled again elsewhere could not be disabled here; an ordinary edit
// was answered done. What the retirement read is refused, and ordinary changes to the organization made here say
// why; a device registered elsewhere after the failure is followed as the database holds it.
func TestAnOrganizationBeingRetiredIsRefusedWholeInTheDatabase(t *testing.T) {
	ctx := context.Background()
	const now = "2026-01-01T00:00:00Z"
	for form, table := range map[string]string{"rows": "cp_state_rows", "snapshot": "cp_state_blobs"} {
		db := stateRowTablesForTest(t)
		open := func() *enrolledinventory.Ledger {
			l := enrolledinventory.NewLedger()
			if form == "rows" {
				l.KeepNewLedgersAsRows()
			}
			if err := l.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
				t.Fatal(err)
			}
			return l
		}
		enrol := func(l *enrolledinventory.Ledger, id, org string) {
			t.Helper()
			if _, err := l.EnrollGroupForTenantContext(ctx, id, org, org, "", "", now, false); err != nil {
				t.Fatalf("%s: enrol %s: %v", form, id, err)
			}
		}
		first := open()
		enrol(first, "x", "tenant_retiring")
		enrol(first, "stays", "tenant_other")
		second := open()
		if _, err := second.RemoveCheckedContext(ctx, "x", "tenant_retiring", now); err != nil {
			t.Fatal(err)
		}
		enrol(second, "y", "tenant_retiring")
		allow := refuseWritesTo(t, db, table)
		if _, err := first.RetireTenantContext(ctx, "tenant_retiring", now); err == nil {
			t.Fatalf("%s: a retirement whose write failed was reported done", form)
		}
		allow()
		if first.IsAdmitted("x") || first.IsAdmitted("y") {
			t.Fatalf("%s: at once after the failed retirement: x %v, y %v", form, first.IsAdmitted("x"), first.IsAdmitted("y"))
		}
		// A device registered through the other control plane after the failure is a decision newer than the
		// retirement, made elsewhere: it is followed here as everywhere (seventh review). What the retirement read
		// stays refused, and every ordinary change to the organization made here is refused with the reason.
		enrol(second, "z", "tenant_retiring")
		if _, err := first.ReloadFromStore(); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"x", "y"} {
			if first.IsAdmitted(id) {
				t.Fatalf("%s: %s is admitted after reading the database", form, id)
			}
		}
		if !first.IsAdmitted("z") || !open().IsAdmitted("z") {
			t.Fatalf("%s: a device registered elsewhere after the failure is not followed", form)
		}
		if _, err := first.SetEnabledContext(ctx, "z", "tenant_retiring", false, now); !errors.Is(err, enrolledinventory.ErrOrganizationBeingRetired) {
			t.Fatalf("%s: disabling a device of the organization answered %v", form, err)
		}
		if _, err := first.EnrollGroupForTenantContext(ctx, "y", "tenant_retiring", "tenant_retiring", "", "a note", now, false); !errors.Is(err, enrolledinventory.ErrOrganizationBeingRetired) {
			t.Fatalf("%s: editing a device of the organization answered %v", form, err)
		}
		enrol(first, "stays-2", "tenant_other")
		if _, err := first.RetireTenantContext(ctx, "tenant_retiring", now); err != nil {
			t.Fatalf("%s: the retry: %v", form, err)
		}
		fresh := open()
		for _, id := range []string{"x", "y", "z"} {
			if fresh.IsAdmitted(id) || first.IsAdmitted(id) {
				t.Fatalf("%s: %s is admitted after the retirement was written", form, id)
			}
		}
		if !fresh.IsAdmitted("stays") || !fresh.IsAdmitted("stays-2") {
			t.Fatalf("%s: another organization's devices were touched", form)
		}
	}
}

// Found in the sixth review of 2026-11-19, in PostgreSQL 18.7, for both forms. The retirement whose write failed
// had read a device another control plane enrolled a moment before, and one that had come to the organization
// from another since; this control plane had not heard of the first and held the second under its earlier
// owner. Neither was refused at its door — which asks "known and not admitted", so a device not heard of is not
// refused. What the retirement read is what is held, at once.
func TestWhatAFailedRetirementReadIsRefusedAtTheDoorInTheDatabase(t *testing.T) {
	ctx := context.Background()
	const now = "2026-01-02T03:04:05Z"
	for form, table := range map[string]string{"rows": "cp_state_rows", "snapshot": "cp_state_blobs"} {
		db := stateRowTablesForTest(t)
		open := func() *enrolledinventory.Ledger {
			l := enrolledinventory.NewLedger()
			if form == "rows" {
				l.KeepNewLedgersAsRows()
			}
			if err := l.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
				t.Fatal(err)
			}
			return l
		}
		enrol := func(l *enrolledinventory.Ledger, id, org string) {
			t.Helper()
			if _, err := l.EnrollGroupForTenantContext(ctx, id, org, org, "", "", now, false); err != nil {
				t.Fatalf("%s: enrol %s: %v", form, id, err)
			}
		}
		a := open()
		enrol(a, "previous-owner-device", "prior")
		enrol(a, "known-retiring-device", "scheduled")
		enrol(a, "other-device", "other")
		b := open()
		if _, err := b.RemoveTenantContext(ctx, "prior"); err != nil {
			t.Fatal(err)
		}
		enrol(b, "previous-owner-device", "scheduled")
		enrol(b, "recent-device", "scheduled")
		allow := refuseWritesTo(t, db, table)
		if _, err := a.RetireTenantContext(ctx, "scheduled", now); err == nil {
			t.Fatalf("%s: a retirement whose write failed was reported done", form)
		}
		allow()
		retiring := []string{"known-retiring-device", "recent-device", "previous-owner-device"}
		for _, id := range retiring {
			if !a.IsRefused(id) {
				e, held := a.EntryFor(id)
				t.Errorf("%s: %s, read by the retirement, is not refused at the door (held=%v as %q)", form, id, held, e.TenantID)
			}
		}
		if a.IsRefused("other-device") {
			t.Errorf("%s: another organization's device is refused", form)
		}
		// Another organization's administrator is answered as before about a device they may not see.
		if _, _, err := a.AllowReenrolmentContext(ctx, "recent-device", "other", now); errors.Is(err, enrolledinventory.ErrOrganizationBeingRetired) || err == nil {
			t.Errorf("%s: another organization was answered %v about a device of the one being retired", form, err)
		}
		if _, _, err := a.AllowReenrolmentContext(ctx, "recent-device", "scheduled", now); !errors.Is(err, enrolledinventory.ErrOrganizationBeingRetired) {
			t.Errorf("%s: the owner's request was answered %v", form, err)
		}
		if _, err := a.RetireTenantContext(ctx, "scheduled", now); err != nil {
			t.Fatalf("%s: the retry: %v", form, err)
		}
		fresh := open()
		for _, id := range retiring {
			if !fresh.IsRefused(id) {
				t.Errorf("%s: %s is not refused by a control plane opened after the retirement was written", form, id)
			}
		}
		if !fresh.IsAdmitted("other-device") {
			t.Errorf("%s: another organization's device changed", form)
		}
		if _, _, err := a.AllowReenrolmentContext(ctx, "recent-device", "scheduled", now); err != nil {
			t.Fatalf("%s: permitting re-enrolment after the retirement was written: %v", form, err)
		}
		if !open().IsAdmitted("recent-device") {
			t.Fatalf("%s: the device permitted to enrol again is not admitted", form)
		}
	}
}
