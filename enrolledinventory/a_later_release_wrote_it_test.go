package enrolledinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// Decided 2026-11-19 (plan A): from 0.5.0 a deployment is updated one machine at a time, so a machine of the
// release before reads a ledger a later release wrote — which may hold fields it does not know — leaving out what
// it does not know, and writes nothing to it, so that nothing the later release wrote is lost by it.

const laterSchema = "enrolled_inventory_state.v6"

// withAFieldNotKnown is a stored record with a field this release does not know.
func withAFieldNotKnown(record []byte) []byte {
	return append([]byte(`{"colour":"blue",`), bytes.TrimPrefix(bytes.TrimSpace(record), []byte("{"))...)
}

// asALaterSnapshot is a snapshot as a later release would write it: its version, a section and a field in every
// entry and group this release does not know.
func asALaterSnapshot(t *testing.T, raw []byte) []byte {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{"entries", "groups"} {
		var rows map[string]json.RawMessage
		if len(top[section]) == 0 {
			continue
		}
		if err := json.Unmarshal(top[section], &rows); err != nil {
			t.Fatal(err)
		}
		for k, r := range rows {
			rows[k] = withAFieldNotKnown(r)
		}
		top[section], _ = json.Marshal(rows)
	}
	top["schema_version"], _ = json.Marshal(laterSchema)
	top["audit"] = json.RawMessage(`{"kept":true}`)
	out, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// writeAsALaterRelease rewrites the rows as a later release would write them.
func (d *rowsForTest) writeAsALaterRelease() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.meta = []byte(`{"schema_version":"` + laterSchema + `","shards":1}`)
	d.version++
	for k, r := range d.records {
		if r.Deleted {
			continue
		}
		r.Record = withAFieldNotKnown(r.Record)
		d.records[k], d.changed[k] = r, d.version
	}
}

func (d *rowsForTest) fingerprint() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	keys := make([]string, 0, len(d.records))
	for k := range d.records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%d", d.snapshot, d.meta, d.version)
	for _, k := range keys {
		fmt.Fprintf(&b, "|%s=%s/%v", k, d.records[k].Record, d.records[k].Deleted)
	}
	return b.String()
}

type laterForm struct {
	name      string
	open      func() *Ledger
	makeLater func()
	state     func() string
}

func laterForms(t *testing.T) []laterForm {
	var forms []laterForm
	for _, asRows := range []bool{false, true} {
		db, open := sharedLedgers(t, asRows)
		name := "a snapshot in a shared store"
		makeLater := func() {
			db.mu.Lock()
			db.snapshot = asALaterSnapshot(t, db.snapshot)
			db.mu.Unlock()
		}
		if asRows {
			name, makeLater = "rows in a shared store", db.writeAsALaterRelease
		}
		forms = append(forms, laterForm{name, open, makeLater, db.fingerprint})
	}
	for _, laterChange := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
		open := func() *Ledger {
			l := NewLedger()
			if err := l.SetPersisterChecked(blobstore.NewSnapshotAndChangesFile(path)); err != nil {
				t.Fatalf("a ledger a later release wrote was not read: %v", err)
			}
			return l
		}
		state := func() string { raw, _ := os.ReadFile(path); return string(raw) }
		name := "a file written whole"
		makeLater := func() {
			raw, _ := os.ReadFile(path)
			whole, err := SnapshotOfFile(raw)
			if err != nil {
				t.Fatal(err)
			}
			store := blobstore.NewSnapshotAndChangesFile(path)
			if _, _, err := store.LoadWithChanges(); err != nil {
				t.Fatal(err)
			}
			if err := store.Save(asALaterSnapshot(t, whole)); err != nil {
				t.Fatal(err)
			}
		}
		if laterChange {
			name = "a file with a later release's change after its snapshot"
			makeLater = func() {
				store := blobstore.NewSnapshotAndChangesFile(path)
				if _, _, err := store.LoadWithChanges(); err != nil {
					t.Fatal(err)
				}
				record := withAFieldNotKnown([]byte(`{"identity":"tablet","enabled":true,"tenant_id":"org","updated_at":"later"}`))
				change, _ := json.Marshal(ledgerChange{Format: ledgerChangeRecordFormat, SchemaVersion: laterSchema,
					Rows: []blobstore.RowChange{{Kind: rowEntry, TenantID: "org", ID: "tablet", Record: record}}})
				if err := store.AppendChange(change); err != nil {
					t.Fatal(err)
				}
			}
		}
		forms = append(forms, laterForm{name, open, makeLater, state})
	}
	return forms
}

func TestALedgerALaterReleaseWroteIsReadAndNotWritten(t *testing.T) {
	ctx := context.Background()
	const now = "2026-11-19T01:00:00Z"
	for _, form := range laterForms(t) {
		t.Run(form.name, func(t *testing.T) {
			a := form.open()
			for _, id := range []string{"laptop", "phone", "tablet"} {
				if _, err := a.EnrollGroupForTenantContext(ctx, id, "org", "org", "", "", now, false); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := a.SetEnabledContext(ctx, "phone", "org", false, now); err != nil {
				t.Fatal(err)
			}
			if _, err := a.CreateGroupContext(ctx, "Finance", "org", "", "high", now); err != nil {
				t.Fatal(err)
			}
			// Another ledger that read the store before a later release wrote it.
			stale := form.open()
			form.makeLater()
			before := form.state()

			b := form.open()
			if !b.IsAdmitted("laptop") || b.IsAdmitted("phone") || !b.IsAdmitted("tablet") || len(b.ListGroups()) != 1 {
				t.Fatalf("a ledger a later release wrote was read as %+v", b.List())
			}
			if e, _ := b.EntryFor("tablet"); e.DeviceEnrolledAt != "" {
				t.Fatalf("a device a later release stored as never enrolled was read as enrolled: %q", e.DeviceEnrolledAt)
			}
			writes := []struct {
				what string
				do   func(l *Ledger) error
			}{
				{"register", func(l *Ledger) error {
					_, err := l.EnrollGroupForTenantContext(ctx, "new", "org", "org", "", "", now, false)
					return err
				}},
				{"register in place", func(l *Ledger) error {
					_, err := l.EnrollGroupForTenant("new-2", "org", "org", "", "", now, false)
					return err
				}},
				{"enable", func(l *Ledger) error { _, err := l.SetEnabledContext(ctx, "phone", "org", true, now); return err }},
				{"enable in place", func(l *Ledger) error { _, err := l.SetEnabledChecked("phone", true, now); return err }},
				{"group", func(l *Ledger) error { _, _, err := l.SetGroupContext(ctx, "laptop", "org", "ring-2", now); return err }},
				{"remove", func(l *Ledger) error { _, err := l.RemoveCheckedContext(ctx, "laptop", "org", now); return err }},
				{"permit again", func(l *Ledger) error { _, _, err := l.AllowReenrolment("laptop", "org", now); return err }},
				{"a device enrols", func(l *Ledger) error {
					_, _, err := l.EnrollDeviceForTenantWithMachine("tablet", "org", "", "", now, "machine-1")
					return err
				}},
				{"retire", func(l *Ledger) error { _, err := l.RetireTenantContext(ctx, "org", now); return err }},
				{"erase", func(l *Ledger) error { _, err := l.RemoveTenantContext(ctx, "org"); return err }},
				// Every write made in place, which a ledger kept in a file makes.
				{"enrol", func(l *Ledger) error { _, err := l.Enroll("new-3", "org", "", now); return err }},
				{"enrol unless disabled", func(l *Ledger) error {
					_, err := l.EnrollGroupUnlessDisabled("new-4", "org", "", "", now)
					return err
				}},
				{"an enrolment reported", func(l *Ledger) error {
					_, err := l.RecordEnrolmentDecidedElsewhere("new-5", "org", "", "", now)
					return err
				}},
				// A name registered: by an administrator, and by the claim an issuer takes before it enrols
				// (fifteenth review of 2026-11-20: a report no longer registers one, so these are the writes that do).
				{"register a device", func(l *Ledger) error {
					_, err := l.EnrollGroupForTenant("new-6", "org", "org", "", "", now, false)
					return err
				}},
				{"a claim registers a name", func(l *Ledger) error {
					_, _, _, err := l.ClaimForAnIssuer(ctx, "org", "new-7", "", 0, now)
					return err
				}},
				{"group in place", func(l *Ledger) error { _, _, err := l.SetGroup("laptop", "ring-3", now); return err }},
				{"kind in place", func(l *Ledger) error { _, _, err := l.SetKind("laptop", KindService, now); return err }},
				{"machine", func(l *Ledger) error { return l.RecordReportedMachine("laptop", "machine-2", now) }},
				{"remove in place", func(l *Ledger) error { _, err := l.RemoveChecked("laptop", now); return err }},
				{"retire in place", func(l *Ledger) error { _, err := l.RetireTenantChecked("org", now); return err }},
				{"erase in place", func(l *Ledger) error { _, err := l.RemoveTenantChecked("org"); return err }},
				{"create a group", func(l *Ledger) error { _, err := l.CreateGroup("Sales", "org", "", "low", now); return err }},
				{"rename a group", func(l *Ledger) error {
					name := "Accounts"
					_, _, err := l.UpdateGroup(l.ListGroups()[0].ID, &name, nil, nil, now)
					return err
				}},
				{"delete a group", func(l *Ledger) error { _, err := l.DeleteGroup(l.ListGroups()[0].ID); return err }},
			}
			held, heldGroups := b.List(), b.ListGroups()
			for _, w := range writes {
				if err := w.do(b); !errors.Is(err, ErrWrittenByALaterRelease) || !errors.Is(err, ErrInventorySave) {
					t.Errorf("%s, on a ledger a later release wrote: %v", w.what, err)
				}
				if !reflect.DeepEqual(held, b.List()) || !reflect.DeepEqual(heldGroups, b.ListGroups()) {
					t.Errorf("%s, refused, changed what is held", w.what)
					held, heldGroups = b.List(), b.ListGroups()
				}
			}
			if form.state() != before {
				t.Fatal("a write changed what a later release wrote")
			}
			// The control plane's inventory is followed, and not saved.
			if err := b.MergeAuthoritative([]Entry{{Identity: "laptop", TenantID: "org", Enabled: false}}, now); err != nil {
				t.Fatal(err)
			}
			if b.IsAdmitted("laptop") || form.state() != before {
				t.Fatal("the control plane's inventory was not followed, or was saved")
			}
			// A ledger that held the store before a later release wrote it finds that out when it writes, whether
			// the write reads the store under its lock or is made in place and saved.
			// The write made in place first: the one that reads under the lock tells this ledger, and would answer for
			// the other.
			for _, w := range []int{3, 0} {
				err := writes[w].do(a)
				if err == nil || form.state() != before {
					t.Fatalf("%s, by a ledger read before a later release wrote it, wrote over it: %v", writes[w].what, err)
				}
			}
			if err := writes[0].do(stale); err == nil || form.state() != before {
				t.Fatalf("%s, by a ledger read before a later release wrote it, wrote over it: %v", writes[0].what, err)
			}
		})
	}
}

// What is read in this release's version, or an earlier one, is read as strictly as before: a field it does not
// know is damage. A later version is a number above this release's, written as numbers are; and what is read of
// it is checked as strictly, field by field, as anything else.
func TestAVersionThisReleaseKnowsIsReadStrictly(t *testing.T) {
	entry := []byte(`{"identity":"laptop","enabled":true,"tenant_id":"org"}`)
	if _, err := decodeEntryRow("laptop", withAFieldNotKnown(entry), enrolledInventoryStateSchemaVersion); err == nil {
		t.Fatal("a field this release does not know was read in its own version")
	}
	if _, err := decodeEntryRow("laptop", withAFieldNotKnown(entry), laterSchema); err != nil {
		t.Fatalf("a later version's field was not left out: %v", err)
	}
	for _, bad := range [][]byte{
		[]byte(`{"identity":"laptop","enabled":"yes","tenant_id":"org"}`),
		[]byte(`{"identity":"laptop","enabled":null,"tenant_id":"org"}`),
		[]byte(`{"identity":"other","enabled":true,"tenant_id":"org"}`),
		[]byte(`{"identity":"laptop","tenant_id":"org","colour":"blue"}`),
	} {
		if _, err := decodeEntryRow("laptop", bad, laterSchema); err == nil {
			t.Fatalf("a later version's record that does not check was read: %s", bad)
		}
	}
	row := []blobstore.RowChange{{Kind: rowEntry, TenantID: "org", ID: "laptop", Record: withAFieldNotKnown(entry)}}
	for meta, wantLater := range map[string]bool{`{"schema_version":"` + enrolledInventoryStateSchemaVersion + `"}`: false, `{"schema_version":"` + laterSchema + `"}`: true} {
		later, err := applyLedgerRows(map[string]Entry{}, map[string]Group{}, row, []byte(meta))
		if wantLater != (err == nil) || later != wantLater {
			t.Fatalf("rows of %s: later=%v err=%v", meta, later, err)
		}
	}
	change, _ := json.Marshal(ledgerChange{Format: ledgerChangeRecordFormat, Rows: row})
	if _, err := applyLedgerChanges(map[string]Entry{}, map[string]Group{}, [][]byte{change}); err == nil {
		t.Fatal("a change in this release's version with a field it does not know was read")
	}
	for _, version := range []string{"enrolled_inventory_state.v03", "enrolled_inventory_state.v", "enrolled_inventory_state.v-3",
		"enrolled_inventory_state.v3 ", "other.v3", "enrolled_inventory_state.v0"} {
		if later, ok := schemaOf(version); ok || later {
			t.Fatalf("%q was read as a version", version)
		}
	}
}

// A ledger the store held from a later release is read, and once the store holds this release's again — a backup
// restored — it is written as before.
func TestALedgerIsWrittenAgainOnceTheStoreIsNoLongerALaterReleases(t *testing.T) {
	db, open := sharedLedgers(t, false)
	ctx := context.Background()
	a := open()
	if _, err := a.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	ours := append([]byte(nil), db.snapshot...)
	db.snapshot = asALaterSnapshot(t, ours)
	db.mu.Unlock()
	b := open()
	if _, err := b.EnrollGroupForTenantContext(ctx, "phone", "org", "org", "", "", "t", false); !errors.Is(err, ErrWrittenByALaterRelease) {
		t.Fatalf("the premise: %v", err)
	}
	db.mu.Lock()
	db.snapshot = ours
	db.mu.Unlock()
	if _, err := b.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.EnrollGroupForTenant("phone", "org", "org", "", "", "t", false); err != nil {
		t.Fatalf("a ledger read again in this release's version is still not written in place: %v", err)
	}
	if _, err := b.EnrollGroupForTenantContext(ctx, "tablet", "org", "org", "", "", "t", false); err != nil {
		t.Fatalf("a ledger read again in this release's version is still not written: %v", err)
	}
}

// The ledger's file is carried into a shared database only when this release can carry all of it; the list a start
// seeds from reads it either way.
func TestALaterReleasesFileIsNotCarriedIntoTheDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := NewLedger()
	if err := l.SetPersisterChecked(blobstore.NewSnapshotAndChangesFile(path)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.EnrollGroupForTenant("laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLedgerFile(path); err != nil {
		t.Fatalf("the premise: %v", err)
	}
	raw, _ := os.ReadFile(path)
	whole, err := SnapshotOfFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	store := blobstore.NewSnapshotAndChangesFile(path)
	if _, _, err := store.LoadWithChanges(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(asALaterSnapshot(t, whole)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLedgerFile(path); !errors.Is(err, ErrWrittenByALaterRelease) {
		t.Fatalf("a later release's ledger was carried as this release reads it: %v", err)
	}
	raw, _ = os.ReadFile(path)
	if seeded, err := SnapshotOfFile(raw); err != nil || !bytes.Contains(seeded, []byte(`"laptop"`)) {
		t.Fatalf("the list a start seeds from could not read a later release's ledger: %v", err)
	} else if !bytes.Contains(seeded, []byte(`"`+laterSchema+`"`)) {
		t.Fatalf("what was read of a later release's ledger was named as this release's: %s", seeded)
	}
}

// A change recorded after the snapshot names the version of the entries in it, as the snapshot does.
func TestARecordedChangeNamesItsVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := NewLedger()
	if err := l.SetPersisterChecked(blobstore.NewSnapshotAndChangesFile(path)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"laptop", "phone"} {
		if _, err := l.EnrollGroupForTenant(id, "org", "org", "", "", "t", false); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(path)
	_, changes, _, err := blobstore.ReadSnapshotAndChanges(raw)
	if err != nil || len(changes) == 0 {
		t.Fatalf("the premise: a change recorded after the snapshot (%d, %v)", len(changes), err)
	}
	var c ledgerChange
	if err := json.Unmarshal(changes[len(changes)-1], &c); err != nil || c.SchemaVersion != enrolledInventoryStateSchemaVersion {
		t.Fatalf("a recorded change names version %q, not %q", c.SchemaVersion, enrolledInventoryStateSchemaVersion)
	}
}

// Every field of a stored entry and group is in the list this release reads, and the list is held to the version:
// a field added to either is a new version (snapshot.go).
func TestEveryStoredFieldIsOfThisVersion(t *testing.T) {
	jsonFields := func(v any) string {
		var names []string
		ty := reflect.TypeOf(v)
		for i := 0; i < ty.NumField(); i++ {
			name, _, _ := strings.Cut(ty.Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" {
				names = append(names, name)
			}
		}
		return strings.Join(names, " ")
	}
	if got := jsonFields(Entry{}); got != strings.Join(strings.Fields(entryFieldsKnown), " ") {
		t.Fatalf("Entry stores %q; the version reads %q", got, entryFieldsKnown)
	}
	if got := jsonFields(Group{}); got != strings.Join(strings.Fields(groupFieldsKnown), " ") {
		t.Fatalf("Group stores %q; the version reads %q", got, groupFieldsKnown)
	}
	// The fields of each version, as it was released. A field added without a new version here is read as damage
	// by every machine of the release before.
	released := map[string][2]string{
		"enrolled_inventory_state.v2": {
			"identity enabled tenant_id group note enrolled_at updated_at device_enrolled_at reenrolment_nonce device_enrolled_nonce removed_at kind machine_ref decision registration claimed_at claimed_nonce claimed_for",
			"id tenant_id name description risk created_at updated_at",
		},
		// 0.5.1 (2026-12-05): the key of the enrolment's certificate (Entry.DeviceKeySHA256).
		"enrolled_inventory_state.v3": {
			"identity enabled tenant_id group note enrolled_at updated_at device_enrolled_at reenrolment_nonce device_enrolled_nonce device_key_sha256 removed_at kind machine_ref decision registration claimed_at claimed_nonce claimed_for",
			"id tenant_id name description risk created_at updated_at",
		},
		// 0.5.2 (2026-12-20): the OS decided for a registration, and that a service was a device (Entry.ReportedOS,
		// Entry.ServiceWasADevice).
		"enrolled_inventory_state.v4": {
			"identity enabled tenant_id group note enrolled_at updated_at device_enrolled_at reenrolment_nonce device_enrolled_nonce device_key_sha256 removed_at kind machine_ref decision registration claimed_at claimed_nonce claimed_for reported_os reported_os_at reported_os_tenant reported_os_registration reported_os_nonce service_was_a_device service_was_a_device_of",
			"id tenant_id name description risk created_at updated_at",
		},
		// 0.6.0 (2026-12-30): the Site an identity was enrolled as a Connector of, and when it was last permitted
		// to enrol again (Entry.ConnectorSite, Entry.ReenrolmentAllowedAt).
		"enrolled_inventory_state.v5": {
			"identity enabled tenant_id group note enrolled_at updated_at device_enrolled_at reenrolment_nonce reenrolment_allowed_at device_enrolled_nonce device_key_sha256 removed_at kind connector_site machine_ref decision registration claimed_at claimed_nonce claimed_for reported_os reported_os_at reported_os_tenant reported_os_registration reported_os_nonce service_was_a_device service_was_a_device_of",
			"id tenant_id name description risk created_at updated_at",
		},
	}
	fields, ok := released[enrolledInventoryStateSchemaVersion]
	if !ok {
		t.Fatalf("version %s has no fields recorded here", enrolledInventoryStateSchemaVersion)
	}
	if strings.Join(strings.Fields(entryFieldsKnown), " ") != fields[0] || strings.Join(strings.Fields(groupFieldsKnown), " ") != fields[1] {
		t.Fatalf("the fields of %s changed without a new version", enrolledInventoryStateSchemaVersion)
	}
}
