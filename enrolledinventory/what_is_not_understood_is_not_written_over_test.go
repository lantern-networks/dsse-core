package enrolledinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// Tenth review of 2026-11-19.

// P1: a ledger that held the shared store before a later release wrote it — a value this release cannot read, a
// kind of device it does not know — saved the whole over it, because only what it could read as a later
// release's was refused. Nothing is written over bytes that do not check, and what the refused change made here is
// not held.
func TestAWholeSaveIsNotMadeOverBytesThatDoNotCheck(t *testing.T) {
	db, open := sharedLedgers(t, false)
	a := open()
	if _, err := a.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "ring-1", "", "t", false); err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	db.snapshot = []byte(strings.Replace(string(asALaterSnapshot(t, db.snapshot)), `"identity":"laptop"`, `"identity":"laptop","kind":"robot"`, 1))
	written := string(db.snapshot)
	db.mu.Unlock()
	if _, _, err := a.SetGroup("laptop", "ring-2", "t"); !errors.Is(err, ErrStoreNotUnderstood) {
		t.Fatalf("a whole save over bytes that do not check: %v", err)
	}
	db.mu.Lock()
	after := string(db.snapshot)
	db.mu.Unlock()
	if after != written {
		t.Fatal("what a later release wrote was written over")
	}
	if e, _ := a.EntryFor("laptop"); e.Group != "ring-1" {
		t.Fatalf("the refused change is held here: group %q", e.Group)
	}
	if _, err := a.EnrollGroupForTenantContext(context.Background(), "phone", "org", "org", "", "", "t", false); err == nil {
		t.Fatal("a write was made after the store was found not to check")
	}
}

// P2: a change made in place whose save the store refused — a later release wrote it since, or another process
// wrote the file — was answered here as made. It is put back; a store a later release wrote is read again.
func TestAChangeTheStoreRefusedIsNotHeld(t *testing.T) {
	for _, form := range laterForms(t) {
		t.Run(form.name, func(t *testing.T) {
			ctx := context.Background()
			a := form.open()
			if _, err := a.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "ring-1", "", "t", false); err != nil {
				t.Fatal(err)
			}
			if _, err := a.CreateGroupContext(ctx, "Finance", "org", "", "high", "t"); err != nil {
				t.Fatal(err)
			}
			form.makeLater()
			held, heldGroups := a.List(), a.ListGroups()
			name := "Accounts"
			changes := map[string]func() error{
				"group":          func() error { _, _, err := a.SetGroup("laptop", "ring-2", "t"); return err },
				"group by route": func() error { _, _, err := a.SetGroupContext(ctx, "laptop", "org", "ring-3", "t"); return err },
				"kind":           func() error { _, _, err := a.SetKind("laptop", KindService, "t"); return err },
				"register":       func() error { _, err := a.EnrollGroupForTenant("new", "org", "org", "", "", "t", false); return err },
				"create a group": func() error { _, err := a.CreateGroup("Sales", "org", "", "", "t"); return err },
				"rename a group": func() error {
					_, _, err := a.UpdateGroup(a.ListGroups()[0].ID, &name, nil, nil, "t")
					return err
				},
				"delete a group": func() error { _, err := a.DeleteGroup(a.ListGroups()[0].ID); return err },
			}
			for what, change := range changes {
				if err := change(); err == nil {
					t.Fatalf("%s: the store did not refuse it", what)
				}
				for _, e := range a.List() {
					if e.Group == "ring-2" || e.Group == "ring-3" || e.Kind == KindService || e.Identity == "new" {
						t.Fatalf("%s: the refused change is held: %+v", what, e)
					}
				}
				for _, g := range a.ListGroups() {
					if g.Name == "Sales" || g.Name == "Accounts" {
						t.Fatalf("%s: the refused group change is held: %+v", what, g)
					}
				}
			}
			if len(a.ListGroups()) != len(heldGroups) || len(a.List()) != len(held) {
				t.Fatalf("what is held changed: %d groups, %d devices", len(a.ListGroups()), len(a.List()))
			}
		})
	}
}

// P2: a later release's file whose organization this release finds nothing of — the later release keeps it where
// this one does not look — was answered as erased, and every erasure delivered again added the organization to
// the ones the next save erases. It is refused, and nothing is noted.
func TestAnErasureIsNotAnsweredOverALaterReleasesLedger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := ledgerOnFile(t, path)
	if _, err := l.EnrollGroupForTenant("laptop", "kept", "kept", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	whole, err := SnapshotOfFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	later := asALaterSnapshot(t, whole)
	later = []byte(strings.Replace(string(later), `"audit":{"kept":true}`, `"labels":{"gone":{"tenant_id":"gone","text":"only a later release knows"}}`, 1))
	store := blobstore.NewSnapshotAndChangesFile(path)
	if _, _, err := store.LoadWithChanges(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(later); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	b := ledgerOnFile(t, path)
	for i := 0; i < 3; i++ {
		if _, err := b.RemoveTenantChecked("gone"); !errors.Is(err, ErrWrittenByALaterRelease) {
			t.Fatalf("an erasure over a later release's ledger was answered %v", err)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("the file was written")
	}
	b.mu.Lock()
	noted := len(b.erased)
	b.mu.Unlock()
	if noted != 0 {
		t.Fatalf("%d erasures were kept for the next save", noted)
	}
}

// P2: a later release's field whose name differs from a known one only by case set the known one, or not, by
// where it stood. Only exact names are read, in whatever order.
func TestAFieldNotKnownDoesNotSetOneKnown(t *testing.T) {
	for _, raw := range []string{
		`{"id":"g","name":"Finance","Name":"Hijack","tenant_id":"org"}`,
		`{"Name":"Hijack","id":"g","tenant_id":"org","name":"Finance"}`,
	} {
		g, err := decodeGroupRow("g", []byte(raw), true)
		if err != nil || g.Name != "Finance" {
			t.Fatalf("%s was read as %+v, %v", raw, g, err)
		}
	}
	for _, raw := range []string{
		`{"identity":"laptop","enabled":false,"Enabled":true,"tenant_id":"org"}`,
		`{"Enabled":true,"identity":"laptop","enabled":false,"tenant_id":"org"}`,
	} {
		e, err := decodeEntryRow("laptop", []byte(raw), laterSchema)
		if err != nil || e.Enabled {
			t.Fatalf("%s was read as enabled: %+v, %v", raw, e, err)
		}
	}
	for _, meta := range []string{
		`{"Schema_Version":"enrolled_inventory_state.v9","schema_version":"` + enrolledInventoryStateSchemaVersion + `"}`,
		`{"schema_version":"` + enrolledInventoryStateSchemaVersion + `","Schema_Version":"enrolled_inventory_state.v9"}`,
	} {
		if later, err := applyLedgerRows(map[string]Entry{}, map[string]Group{}, nil, []byte(meta)); err != nil || later {
			t.Fatalf("the rows' version was taken from a field not known (%s): later=%v %v", meta, later, err)
		}
	}
	row := `{"Kind":"entry","kind":"group","TenantID":"org","ID":"laptop","Record":{"identity":"laptop","enabled":true,"tenant_id":"org"},"Deleted":false,"Erase":false}`
	change := `{"format":"` + ledgerChangeRecordFormat + `","schema_version":"` + laterSchema + `","Format":"other","rows":[` + row + `]}`
	entries := map[string]Entry{}
	if _, err := applyLedgerChanges(entries, map[string]Group{}, [][]byte{[]byte(change)}); err != nil || !entries["laptop"].Enabled {
		t.Fatalf("a later change was read as %v, %v", entries, err)
	}
	clean := `{"Kind":"entry","TenantID":"org","ID":"laptop","Record":{"identity":"laptop","enabled":true,"tenant_id":"org"},"Deleted":false,"Erase":false}`
	for what, current := range map[string]string{
		"the change":      `{"format":"` + ledgerChangeRecordFormat + `","Format":"other","rows":[` + clean + `]}`,
		"one of its rows": `{"format":"` + ledgerChangeRecordFormat + `","rows":[` + row + `]}`,
	} {
		if _, err := applyLedgerChanges(map[string]Entry{}, map[string]Group{}, [][]byte{[]byte(current)}); err == nil {
			t.Fatalf("a change of this release's version with a field it does not know in %s was read", what)
		}
	}
}

// P2: a kind of row a later release added made the whole ledger unreadable as rows, and as changes after a file's
// snapshot, where a section a later release added to a snapshot is left out. It is left out in every form; in this
// release's version it is still damage.
func TestAKindOfRowALaterReleaseAddedIsLeftOut(t *testing.T) {
	entry := blobstore.RowChange{Kind: rowEntry, TenantID: "org", ID: "laptop", Record: json.RawMessage(`{"identity":"laptop","enabled":true,"tenant_id":"org"}`)}
	label := blobstore.RowChange{Kind: "label", TenantID: "org", ID: "l1", Record: json.RawMessage(`{"text":"a later release's"}`)}
	rows := []blobstore.RowChange{label, entry}
	entries := map[string]Entry{}
	if later, err := applyLedgerRows(entries, map[string]Group{}, rows, []byte(`{"schema_version":"`+laterSchema+`"}`)); err != nil || !later || !entries["laptop"].Enabled {
		t.Fatalf("rows with a later release's kind: later=%v %v %v", later, entries, err)
	}
	if _, err := applyLedgerRows(map[string]Entry{}, map[string]Group{}, rows, nil); err == nil {
		t.Fatal("a kind of row this release does not know was read in its own version")
	}
	change, _ := json.Marshal(ledgerChange{Format: ledgerChangeRecordFormat, SchemaVersion: laterSchema, Rows: rows})
	entries = map[string]Entry{}
	if later, err := applyLedgerChanges(entries, map[string]Group{}, [][]byte{change}); err != nil || !later || !entries["laptop"].Enabled {
		t.Fatalf("a later change with a later release's kind: later=%v %v %v", later, entries, err)
	}
}

// P2: an Edge that knows its ledger is a later release's checked nothing of it before the device's one-time token
// was used and the shared claim taken; the enrolment was then refused, and the token was gone. It is refused
// before either.
func TestAnEnrolmentIsRefusedBeforeTheTokenAndTheClaim(t *testing.T) {
	db, open := sharedLedgers(t, false)
	a := open()
	if _, err := a.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	db.snapshot = asALaterSnapshot(t, db.snapshot)
	db.mu.Unlock()
	b := open()
	claim := &namingClaimer{stubClaimer: *newStubClaimer()}
	b.SetIdentityClaimer(claim)
	if err := b.WouldRefuseEnrolment("laptop", "org", "machine-1"); !errors.Is(err, ErrWrittenByALaterRelease) {
		t.Fatalf("the check made before the token is used: %v", err)
	}
	if _, _, err := b.EnrollDeviceForTenantWithMachine("laptop", "org", "", "", "t", "machine-1"); !errors.Is(err, ErrWrittenByALaterRelease) {
		t.Fatalf("an enrolment: %v", err)
	}
	if len(claim.sent) != 0 {
		t.Fatal("the shared claim was asked for an enrolment that was refused")
	}
}

// The note at the end of the tenth review: every version up to this release's is read as known, so that the
// release that raises the version still reads the one before.
func TestEveryVersionUpToThisReleasesIsKnown(t *testing.T) {
	own, ok := schemaNumber(enrolledInventoryStateSchemaVersion)
	if !ok {
		t.Fatal("this release's version is not a version")
	}
	for n := 1; n <= own+1; n++ {
		later, ok := schemaOf(fmt.Sprintf("enrolled_inventory_state.v%d", n))
		if !ok || later != (n > own) {
			t.Fatalf("v%d: later=%v ok=%v", n, later, ok)
		}
	}
	// And as the release that raises it to v3 will read: v2 is still its own kind of earlier.
	for n := 1; n <= 4; n++ {
		later, ok := schemaAgainst(fmt.Sprintf("enrolled_inventory_state.v%d", n), 3)
		if !ok || later != (n > 3) {
			t.Fatalf("a release of v3 reads v%d as later=%v ok=%v", n, later, ok)
		}
	}
}

// A report of an enrolment is recorded on the registration and under the permission it was made under, and on no
// other: one delayed past a permission to enrol again, or past the name being registered again, is refused, and the
// registration that stands is left as it is. One that does not say what it was made under is recorded only where
// nothing could tell it apart (eleventh review).
func TestAReportIsRecordedOnlyOnWhatItWasMadeUnder(t *testing.T) {
	cp := NewLedger()
	made := addDevice(t, cp, "laptop", "org", "t")
	zero := 0
	if _, err := cp.recordEnrolmentReport("laptop", "org", "", "", "machine-1", "t", MadeUnder{Registration: made.Registration, Grant: &zero}); err != nil {
		t.Fatalf("a report of the registration and permission that stand: %v", err)
	}
	if _, _, err := cp.AllowReenrolment("laptop", "org", "t2"); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.recordEnrolmentReport("laptop", "org", "", "", "machine-1", "t3", MadeUnder{Registration: made.Registration, Grant: &zero}); !errors.Is(err, ErrRegistrationEnded) {
		t.Fatalf("a report delayed past a permission to enrol again: %v", err)
	}
	for _, under := range []MadeUnder{{}, {Registration: made.Registration}, {Grant: &zero}} {
		if _, err := cp.recordEnrolmentReport("laptop", "org", "", "", "machine-1", "t3", under); !errors.Is(err, ErrRegistrationEnded) {
			t.Fatalf("a report that does not say what it was made under (%+v), of a name registered under one: %v", under, err)
		}
	}
	if e, _ := cp.EntryFor("laptop"); e.DeviceEnrolledAt != "" || e.MachineRef != "" {
		t.Fatalf("a refused report was recorded: %+v", e)
	}
	if _, err := cp.RemoveTenantChecked("org"); err != nil {
		t.Fatal(err)
	}
	again := addDevice(t, cp, "laptop", "org", "t4")
	one := 1
	for _, under := range []MadeUnder{{Registration: made.Registration, Grant: &one}, {Registration: made.Registration, Grant: &zero}} {
		if _, err := cp.recordEnrolmentReport("laptop", "org", "", "", "machine-1", "t5", under); !errors.Is(err, ErrRegistrationEnded) {
			t.Fatalf("a report of a registration that ended: %v", err)
		}
	}
	if e, _ := cp.EntryFor("laptop"); e.DeviceEnrolledAt != "" || e.Registration != again.Registration {
		t.Fatalf("the registration that stands was changed: %+v", e)
	}
	if _, err := cp.recordEnrolmentReport("ghost", "org", "", "", "machine-9", "t5", MadeUnder{Registration: made.Registration, Grant: &zero}); !errors.Is(err, ErrRegistrationEnded) {
		t.Fatalf("a report of a registration of a name no longer registered: %v", err)
	}
	if _, ok := cp.EntryFor("ghost"); ok {
		t.Fatal("a report of a registration that ended registered the name")
	}
	// A report of a name not registered, saying nothing of a registration, is late, and registers nothing: the claim
	// before an enrolment registers the name (fifteenth review: a late report made a device again in an
	// organization erased since).
	for _, under := range []MadeUnder{{Grant: &zero}, {}} {
		if _, err := cp.recordEnrolmentReport("tablet", "org", "", "", "machine-2", "t6", under); !errors.Is(err, ErrRegistrationEnded) {
			t.Fatalf("a report of a name not registered: %v", err)
		}
	}
	if _, ok := cp.EntryFor("tablet"); ok {
		t.Fatal("a report of a name not registered registered it")
	}
}

// The claim is taken on the control plane's entry, for the registration that stands, while the device is enabled,
// under the permission in force, once; it is given back only by a release of the same registration and permission;
// a name not registered is registered by the claim; the claims an Edge offers as it starts are recorded only where
// they stand; a report settles the claim; and the claim goes with the entry (eleventh review).
func TestAClaimIsTakenOnTheEntry(t *testing.T) {
	ctx := context.Background()
	cp := NewLedger()
	made := addDevice(t, cp, "laptop", "org", "t")
	claim := func(tenant, id, sent string, grant int) (bool, string, error) {
		t.Helper()
		ok, named, reason, err := cp.ClaimForAnIssuer(ctx, tenant, id, sent, grant, "t")
		if err != nil {
			t.Fatal(err)
		}
		return ok, named, reason
	}
	if _, _, reason := claim("org", "laptop", "0123456789abcdef", 0); !errors.Is(reason, ErrRegistrationEnded) {
		t.Fatalf("a claim of another registration: %v", reason)
	}
	if _, _, reason := claim("other", "laptop", "", 0); !errors.Is(reason, ErrIdentityOwnedByAnotherTenant) {
		t.Fatalf("a claim of another organization's name: %v", reason)
	}
	if _, _, reason := claim("org", "laptop", "", 1); !errors.Is(reason, ErrRegistrationEnded) {
		t.Fatalf("a claim under a permission not in force: %v", reason)
	}
	if _, err := cp.SetEnabledChecked("laptop", false, "t"); err != nil {
		t.Fatal(err)
	}
	if _, _, reason := claim("org", "laptop", made.Registration, 0); !errors.Is(reason, ErrIdentityDisabled) {
		t.Fatalf("a claim of a disabled device: %v", reason)
	}
	if _, err := cp.SetEnabledChecked("laptop", true, "t"); err != nil {
		t.Fatal(err)
	}
	ok, named, reason := claim("org", "laptop", "", 0)
	if !ok || named != made.Registration {
		t.Fatalf("a claim sent without a registration: %v %q %v", ok, named, reason)
	}
	if ok, _, reason := claim("org", "laptop", made.Registration, 0); ok || !errors.Is(reason, ErrIdentityClaimedElsewhere) {
		t.Fatalf("a second claim under the same permission: %v %v", ok, reason)
	}
	for _, other := range []string{"0123456789abcdef", ""} {
		if err := cp.ReleaseForAnIssuer(ctx, "org", "laptop", other, 0); err != nil {
			t.Fatal(err)
		}
		if e, _ := cp.EntryFor("laptop"); e.ClaimedAt == "" {
			t.Fatalf("a release of another registration (%q) gave back the claim", other)
		}
	}
	if err := cp.ReleaseForAnIssuer(ctx, "org", "laptop", made.Registration, 0); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := claim("org", "laptop", made.Registration, 0); !ok {
		t.Fatal("a claim given back could not be taken again")
	}
	// A registration of a name no longer registered is not claimed, and does not register it.
	if _, _, reason := claim("org", "nothing", "0123456789abcdef", 0); !errors.Is(reason, ErrRegistrationEnded) {
		t.Fatalf("a claim of a registration of a name not registered: %v", reason)
	}
	if _, ok := cp.EntryFor("nothing"); ok {
		t.Fatal("a claim of a registration that ended registered the name")
	}
	// A name not registered is registered by the claim, under a registration it names.
	ok, named, _ = claim("org", "printer", "", 0)
	e, held := cp.EntryFor("printer")
	if !ok || !held || !e.Enabled || !isMark(named) || e.Registration != named || e.ClaimedAt == "" {
		t.Fatalf("a claim of a name not registered: %v %q %+v", ok, named, e)
	}
	// The claims an Edge offers as it starts. One that names no registration, of a name registered under one, is
	// not recorded: which registration it is of cannot be told.
	other := addDevice(t, cp, "tablet", "org", "t")
	if recorded, err := cp.RecordClaimsOffered(ctx, []IdentityClaim{{TenantID: "org", Identity: "tablet", Grant: 0}}, "t"); err != nil || recorded != 0 {
		t.Fatalf("an offer naming no registration was recorded: %d %v", recorded, err)
	}
	recorded, err := cp.RecordClaimsOffered(ctx, []IdentityClaim{
		{TenantID: "org", Identity: "tablet", Grant: 0, Registration: "0123456789abcdef"},
		{TenantID: "org", Identity: "tablet", Grant: 0},
		{TenantID: "org", Identity: "unknown", Grant: 0},
		{TenantID: "org", Identity: "tablet", Grant: 0, Registration: other.Registration},
	}, "t")
	if err != nil || recorded != 1 {
		t.Fatalf("recorded %d of the claims offered: %v", recorded, err)
	}
	if _, ok := cp.EntryFor("unknown"); ok {
		t.Fatal("an offered claim registered a name")
	}
	// A report settles the claim; an erasure takes it with the entry.
	zero := 0
	if _, err := cp.recordEnrolmentReport("tablet", "org", "", "", "m", "t", MadeUnder{Registration: other.Registration, Grant: &zero}); err != nil {
		t.Fatal(err)
	}
	if e, _ := cp.EntryFor("tablet"); e.ClaimedAt != "" || e.DeviceEnrolledAt == "" {
		t.Fatalf("the report did not settle the claim: %+v", e)
	}
	if _, _, reason := claim("org", "tablet", other.Registration, 0); !errors.Is(reason, ErrIdentityClaimedElsewhere) {
		t.Fatalf("a claim of a name enrolled under the permission: %v", reason)
	}
	if _, err := cp.RemoveChecked("printer", "t"); err != nil {
		t.Fatal(err)
	}
	if _, _, reason := claim("org", "printer", "", 0); !errors.Is(reason, ErrIdentityRemoved) {
		t.Fatalf("a claim of a name removed: %v", reason)
	}
	if _, err := cp.RemoveTenantChecked("org"); err != nil {
		t.Fatal(err)
	}
	again := addDevice(t, cp, "laptop", "org", "t")
	if ok, named, reason := claim("org", "laptop", again.Registration, 0); !ok || named != again.Registration {
		t.Fatalf("the name registered again after its organization was erased could not be claimed: %v", reason)
	}
	// The claim is not sent to Edges.
	for _, sent := range cp.ForTheBundle() {
		if sent.ClaimedAt != "" {
			t.Fatalf("a claim was sent to Edges: %+v", sent)
		}
	}
}

// A ledger the store refused a change of because a later release wrote it since holds, after the refusal, what the
// later release wrote: it is read again.
func TestARefusalByALaterReleaseReadsTheStoreAgain(t *testing.T) {
	db, open := sharedLedgers(t, false)
	a := open()
	if _, err := a.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	b := open()
	if _, err := b.EnrollGroupForTenantContext(context.Background(), "added-later", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	db.snapshot = asALaterSnapshot(t, db.snapshot)
	db.mu.Unlock()
	if _, _, err := a.SetGroup("laptop", "ring-2", "t"); !errors.Is(err, ErrWrittenByALaterRelease) {
		t.Fatalf("the premise: %v", err)
	}
	if !a.IsAdmitted("added-later") {
		t.Fatal("what the store holds was not read again after the refusal")
	}
}

// The count of permissions goes on through a removal: brought back, a name is permitted above the count a claim
// was taken under before — a claim of a registration that names none (a seeded name) included.
func TestThePermissionCountGoesOnThroughARemoval(t *testing.T) {
	l := NewLedger()
	l.SeedFromStatic(map[string]struct{}{"server": {}}, "t")
	claim := newStubClaimer()
	l.SetIdentityClaimer(claim)
	for i := 0; i < 2; i++ {
		if _, _, err := l.AllowReenrolment("server", "", "t"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.EnrollDeviceForTenant("server", "", "", "", "t"); err != nil {
		t.Fatalf("the premise: %v", err)
	}
	if _, err := l.RemoveChecked("server", "t"); err != nil {
		t.Fatal(err)
	}
	back, _, err := l.AllowReenrolment("server", "", "t")
	if err != nil {
		t.Fatal(err)
	}
	if back.ReenrolmentNonce <= 2 {
		t.Fatalf("brought back at permission %d, not above the 2 the claim stands at", back.ReenrolmentNonce)
	}
	if _, err := l.EnrollDeviceForTenant("server", "", "", "", "t"); err != nil {
		t.Fatalf("a name brought back could not enrol: %v", err)
	}
}

// An erasure made in place by a ledger that read the store before a later release wrote it says why it was not
// made: the store answers so when it is saved.
func TestAnErasureRefusedByALaterReleaseSaysSo(t *testing.T) {
	db, open := sharedLedgers(t, false)
	a := open()
	if _, err := a.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	db.snapshot = asALaterSnapshot(t, db.snapshot)
	db.mu.Unlock()
	if _, err := a.RemoveTenantChecked("org"); !errors.Is(err, ErrWrittenByALaterRelease) {
		t.Fatalf("an erasure refused by a later release's store was answered %v", err)
	}
	if !a.IsAdmitted("laptop") {
		t.Fatal("the refused erasure is held")
	}
}

// Eleventh review, P1: a ledger that was read and is gone from the store — the snapshot's row deleted, or emptied —
// was made again by the next change in place, from what this process held and without what others wrote since.
func TestALedgerThatWasReadIsNotMadeAgain(t *testing.T) {
	for _, gone := range []struct {
		name string
		with []byte
	}{{"deleted", nil}, {"emptied", []byte("{}")}} {
		t.Run(gone.name, func(t *testing.T) {
			db, open := sharedLedgers(t, false)
			a := open()
			if _, err := a.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "ring-1", "", "t", false); err != nil {
				t.Fatal(err)
			}
			db.mu.Lock()
			db.snapshot = gone.with
			db.mu.Unlock()
			if _, _, err := a.SetGroup("laptop", "ring-2", "t"); err == nil {
				t.Fatal("a ledger gone from the store was made again")
			}
			if _, err := a.EnrollGroupForTenantContext(context.Background(), "phone", "org", "org", "", "", "t", false); err == nil {
				t.Fatal("a ledger gone from the store was made again by a change read under its lock")
			}
			db.mu.Lock()
			after := db.snapshot
			db.mu.Unlock()
			if string(after) != string(gone.with) {
				t.Fatalf("the store holds %q", after)
			}
			if e, _ := a.EntryFor("laptop"); e.Group != "ring-1" {
				t.Fatalf("the refused change is held: %q", e.Group)
			}
		})
	}
}

// Eleventh review, P2: once a store was found unreadable, the next change made in place was answered with an error
// and held all the same; so was one refused because rows read under their lock did not check.
func TestEveryChangeRefusedBeforeWritingIsPutBack(t *testing.T) {
	t.Run("a snapshot found unreadable, twice", func(t *testing.T) {
		db, open := sharedLedgers(t, false)
		a := open()
		if _, err := a.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "ring-1", "", "t", false); err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		db.snapshot = []byte(`{"schema_version":"enrolled_inventory_state.v2","entries":{"laptop":{"identity":"laptop","enabled":"yes"}}}`)
		db.mu.Unlock()
		for i := 0; i < 3; i++ {
			if _, _, err := a.SetGroup("laptop", fmt.Sprintf("ring-%d", i+2), "t"); err == nil {
				t.Fatalf("try %d: a change over a store that does not check", i)
			}
			if e, _ := a.EntryFor("laptop"); e.Group != "ring-1" {
				t.Fatalf("try %d: the refused change is held: %q", i, e.Group)
			}
		}
	})
	t.Run("rows that do not check", func(t *testing.T) {
		db, open := sharedLedgers(t, true)
		a := open()
		if _, err := a.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "ring-1", "", "t", false); err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		for k, r := range db.records {
			r.Record = json.RawMessage(`{"identity":"laptop","enabled":"yes","tenant_id":"org"}`)
			db.records[k] = r
		}
		db.mu.Unlock()
		if _, _, err := a.SetGroup("laptop", "ring-2", "t"); err == nil {
			t.Fatal("a change over rows that do not check")
		}
		if e, _ := a.EntryFor("laptop"); e.Group != "ring-1" {
			t.Fatalf("the refused change is held: %q", e.Group)
		}
	})
}

// Eleventh review, P2: an Edge that holds a later release's ledger file, and follows the control plane's
// configuration in memory, lost what it had been sent when an unrelated change in place was refused: the file was
// read again. What is already known to be read-only is not read again.
func TestARefusalDoesNotTakeBackWhatTheControlPlaneSent(t *testing.T) {
	form := laterForms(t)[2] // a file written whole
	a := form.open()
	if _, err := a.EnrollGroupForTenantContext(context.Background(), "laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	form.makeLater()
	edge := form.open()
	if err := edge.MergeAuthoritative([]Entry{{Identity: "laptop", TenantID: "org", Enabled: true, Note: "sent by the control plane"}}, "t"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := edge.SetGroup("laptop", "ring-2", "t"); err == nil {
		t.Fatal("the premise: the change is refused")
	}
	if e, _ := edge.EntryFor("laptop"); e.Note != "sent by the control plane" {
		t.Fatalf("what the control plane sent was taken back: %+v", e)
	}
}

// Eleventh review, P2: a process holding a ledger file another writer has written since — what it holds of an
// organization, nothing — answered an erasure of it as done without writing. The file is checked first.
func TestAnErasureOfNothingChecksTheFileIsAsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	a := ledgerOnFile(t, path)
	if _, err := a.EnrollGroupForTenant("kept", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	stale := ledgerOnFile(t, path)
	if _, err := a.EnrollGroupForTenant("laptop", "gone", "gone", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if _, err := stale.RemoveTenantChecked("gone"); err == nil {
		t.Fatal("an erasure was answered as done over a file another writer wrote since")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("the file was written")
	}
}

// Eleventh review, P2: a version stored as null is not a version — of rows, or of a change — and a change's rows
// stored as null are not none.
func TestANullIsNotAVersion(t *testing.T) {
	if _, err := applyLedgerRows(map[string]Entry{}, map[string]Group{}, nil, []byte(`{"schema_version":null}`)); err == nil {
		t.Fatal("rows of a null version were read")
	}
	for _, change := range []string{
		`{"format":"` + ledgerChangeRecordFormat + `","schema_version":null,"rows":[]}`,
		`{"format":"` + ledgerChangeRecordFormat + `","rows":null}`,
	} {
		if _, err := applyLedgerChanges(map[string]Entry{}, map[string]Group{}, [][]byte{[]byte(change)}); err == nil {
			t.Fatalf("%s was read", change)
		}
	}
}

// Eleventh review, P2: the list a start seeds from reads the ledger's shape as the ledger reads it.
func TestTheSeedListReadsTheLedgerAsTheLedgerDoes(t *testing.T) {
	raw := []byte(`{"schema_version":"` + laterSchema + `","entries":{"laptop":{"identity":"laptop","enabled":false,"Enabled":true,"colour":{"r":1}},"phone":{"identity":"phone","enabled":true}}}`)
	admitted, err := AdmittedIn(raw)
	if err != nil || len(admitted) != 1 || admitted[0] != "phone" {
		t.Fatalf("admitted %v, %v", admitted, err)
	}
}
