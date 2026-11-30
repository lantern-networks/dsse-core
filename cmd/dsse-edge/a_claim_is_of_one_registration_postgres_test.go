package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// Tenth and eleventh reviews, on a real PostgreSQL: the one-time claim on a device name, through the control
// plane's claim route as Edges take it, is taken on the control plane's entry for the name, of one registration.
//
//   - A name enrolled under a later permission, removed and brought back: the count of permissions started again,
//     and the claim of the registration that ended refused the new one.
//   - An organization erased and made again while an Edge was away: as it started, the Edge offered the claims of
//     the registrations that had ended, and they refused the devices registered since; and an erasure cleared the
//     claims after the ledger, by name.
func TestAClaimIsOfOneRegistrationThroughTheControlPlane(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	cp := enrolledinventory.NewLedger()
	cp.KeepNewLedgersAsRows()
	if err := cp.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerEnrolledIdentityClaimFleetRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h },
		adminRBACMatrixClaims{}, cp, nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	edge := func() *enrolledinventory.Ledger {
		store, err := cpStateBlobPersister(filepath.Join(t.TempDir(), "enrolled_inventory.json"), nil, "enrolled_inventory")
		if err != nil {
			t.Fatal(err)
		}
		l := enrolledinventory.NewLedger()
		l.FollowsAControlPlane()
		if err := l.SetPersisterChecked(store); err != nil {
			t.Fatal(err)
		}
		l.SetIdentityClaimer(newRemoteEnrolledIdentityClaims(srv.URL, "t", srv.Client()))
		return l
	}
	send := func(l *enrolledinventory.Ledger) {
		t.Helper()
		if err := l.MergeAuthoritative(cp.ForTheBundle(), "2026-11-19T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	enrol := func(l *enrolledinventory.Ledger, id, org, machine string) (enrolledinventory.Entry, error) {
		e, _, err := l.EnrollDeviceForTenantWithMachine(id, org, "", "", "2026-11-19T01:00:00Z", machine)
		return e, err
	}
	claimed := func(id string) string {
		e, _ := cp.EntryFor(id)
		return e.ClaimedAt
	}

	t.Run("removed and brought back", func(t *testing.T) {
		if _, err := cp.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "t", false); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, _, err := cp.AllowReenrolmentContext(ctx, "laptop", "org", "t"); err != nil {
				t.Fatal(err)
			}
		}
		e := edge()
		send(e)
		if _, err := enrol(e, "laptop", "org", "machine-1"); err != nil {
			t.Fatalf("the premise: %v", err)
		}
		if claimed("laptop") == "" {
			t.Fatal("the premise: the claim is on the control plane's entry")
		}
		if _, err := cp.RemoveCheckedContext(ctx, "laptop", "org", "t"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := cp.AllowReenrolmentContext(ctx, "laptop", "org", "t"); err != nil {
			t.Fatal(err)
		}
		send(e)
		if _, err := enrol(e, "laptop", "org", "machine-2"); err != nil {
			t.Fatalf("a name brought back from a removal could not enrol: %v", err)
		}
	})

	t.Run("an organization made again while an Edge was away", func(t *testing.T) {
		if _, err := cp.EnrollGroupForTenantContext(ctx, "desktop", "org-2", "org-2", "", "", "t", false); err != nil {
			t.Fatal(err)
		}
		away := edge()
		send(away)
		if _, err := enrol(away, "desktop", "org-2", "machine-3"); err != nil {
			t.Fatalf("the premise: %v", err)
		}
		// And a name the control plane had not registered: the claim registers it and names its registration,
		// and the report is recorded on that registration.
		printer, err := enrol(away, "printer", "org-2", "machine-5")
		if err != nil {
			t.Fatalf("the premise: %v", err)
		}
		if held, _ := cp.EntryFor("printer"); held.Registration == "" || held.Registration != printer.Registration {
			t.Fatalf("the claim did not register the name under the registration the Edge holds: %+v %+v", held, printer)
		}
		zero := 0
		if _, err := cp.RecordEnrolmentReportContext(ctx, "printer", "org-2", "", "", "machine-5", "t",
			enrolledinventory.MadeUnder{Registration: printer.Registration, Grant: &zero}); err != nil {
			t.Fatal(err)
		}
		if _, err := cp.RemoveTenantContext(ctx, "org-2"); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"desktop", "printer"} {
			if _, err := cp.EnrollGroupForTenantContext(ctx, name, "org-2", "org-2", "", "", "t", false); err != nil {
				t.Fatal(err)
			}
		}
		// The Edge that was away starts, and offers what it enrolled before.
		if _, err := away.BackfillIdentityClaims(ctx); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"desktop", "printer"} {
			if got := claimed(name); got != "" {
				t.Fatalf("a claim of the registration that ended was recorded for %q", name)
			}
		}
		fresh := edge()
		send(fresh)
		for _, name := range []string{"desktop", "printer"} {
			if _, err := enrol(fresh, name, "org-2", "machine-new-"+name); err != nil {
				t.Fatalf("%q, registered since, was refused by a claim of the registration that ended: %v", name, err)
			}
		}
	})
}

// A claim of a registration that ended is refused at the control plane, and what the Edge holds is not claimed.
func TestAClaimOfARegistrationThatEndedIsRefused(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	claims := claimTableForTest(t, db)
	cp := enrolledinventory.NewLedger()
	if err := cp.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerEnrolledIdentityClaimFleetRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, claims, cp, nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	remote := newRemoteEnrolledIdentityClaims(srv.URL, "t", srv.Client())
	made, err := cp.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, _, err := remote.ClaimIdentity(ctx, "org", "laptop", "0123456789abcdef", 0); err != nil || claimed {
		t.Fatalf("a claim of another registration was taken: %v %v", claimed, err)
	}
	claimed, named, err := remote.ClaimIdentity(ctx, "org", "laptop", "", 0)
	if err != nil || !claimed || named != made.Registration {
		t.Fatalf("a claim sent without a registration: %v %q %v", claimed, named, err)
	}
}

// A report of an enrolment reaches the control plane's machine door with what it was made under, and one made under
// a permission that has been followed by another is settled there — 409 — and recorded on nothing.
func TestAReportOfAnEndedPermissionIsSettledAtTheDoor(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	cp := enrolledinventory.NewLedger()
	if err := cp.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
		t.Fatal(err)
	}
	made, err := cp.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerEnrolmentReportRoute(mux, cp, nil, "", true, nil)
	post := func(grant int) int {
		body, _ := json.Marshal(map[string]any{"identity": "laptop", "tenant_id": "org", "machine_ref": "machine-1",
			"registration": made.Registration, "grant": grant})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/enrolment-report", strings.NewReader(string(body))))
		return w.Code
	}
	if _, _, err := cp.AllowReenrolmentContext(ctx, "laptop", "org", "t"); err != nil {
		t.Fatal(err)
	}
	if code := post(0); code != http.StatusConflict {
		t.Fatalf("a report made under the permission before was answered %d", code)
	}
	if e, _ := cp.EntryFor("laptop"); e.DeviceEnrolledAt != "" || e.MachineRef != "" {
		t.Fatalf("it was recorded: %+v", e)
	}
	if code := post(1); code != http.StatusNoContent {
		t.Fatalf("a report made under the permission in force was answered %d", code)
	}
}

// P1 on a real PostgreSQL: a control plane that read the ledger before a later release wrote a value it cannot read
// does not save the whole over it, and does not hold the change it was refused.
func TestNothingIsSavedOverALedgerThatDoesNotCheckOnPostgres(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	a := enrolledinventory.NewLedger()
	if err := a.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "ring-1", "", "t", false); err != nil {
		t.Fatal(err)
	}
	writeAsALaterRelease(t, db, "snapshot")
	var payload []byte
	if err := db.QueryRow(`SELECT payload FROM cp_state_blobs WHERE store_key='enrolled_inventory'`).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	payload = []byte(strings.Replace(string(payload), `"identity":"laptop"`, `"identity":"laptop","kind":"robot"`, 1))
	if _, err := db.Exec(`UPDATE cp_state_blobs SET payload=$1 WHERE store_key='enrolled_inventory'`, payload); err != nil {
		t.Fatal(err)
	}
	before := ledgerInTheDatabase(t, db)
	if _, _, err := a.SetGroup("laptop", "ring-2", "t"); !errors.Is(err, enrolledinventory.ErrStoreNotUnderstood) {
		t.Fatalf("a whole save over a ledger that does not check: %v", err)
	}
	if ledgerInTheDatabase(t, db) != before {
		t.Fatal("the ledger a later release wrote was written over")
	}
	if e, _ := a.EntryFor("laptop"); e.Group != "ring-1" {
		t.Fatalf("the refused change is held: %q", e.Group)
	}
}

func claimTableForTest(t *testing.T, db *sql.DB) postgresEnrolledIdentityClaims {
	t.Helper()
	_, _ = db.Exec(`DROP TABLE IF EXISTS enrolled_identity_claims`)
	_, _ = db.Exec(`DROP TABLE IF EXISTS enrolled_identity_claim_barrier`)
	_, _ = db.Exec(`DROP TABLE IF EXISTS enrolled_identity_claim_erasures`)
	_, _ = db.Exec(`DROP TABLE IF EXISTS enrolled_identity_claim_incarnations`)
	_, _ = db.Exec(`DELETE FROM schema_migrations WHERE version IN ('035','036','037','064','065','066','068')`)
	t.Cleanup(func() {
		_, _ = db.Exec(`DROP TABLE IF EXISTS enrolled_identity_claims`)
		_, _ = db.Exec(`DROP TABLE IF EXISTS enrolled_identity_claim_barrier`)
		_, _ = db.Exec(`DROP TABLE IF EXISTS enrolled_identity_claim_erasures`)
		_, _ = db.Exec(`DROP TABLE IF EXISTS enrolled_identity_claim_incarnations`)
	})
	claims, err := setupPostgresEnrolledIdentityClaims(context.Background(), db, "../../migrations", true, "cp-test")
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

// The claim table, which issuers without a control plane take their claims in, is of no registration: two such
// issuers, each naming its own registrations, do not each take the claim on one name (eleventh review).
func TestTheClaimTableIsOfNoRegistration(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	claims := claimTableForTest(t, db)
	if ok, _, err := claims.ClaimIdentity(ctx, "org", "laptop", "0123456789abcdef", 0); err != nil || !ok {
		t.Fatalf("the premise: %v %v", ok, err)
	}
	if ok, _, err := claims.ClaimIdentity(ctx, "org", "laptop", "fedcba9876543210", 0); err != nil || ok {
		t.Fatalf("a second issuer's own registration took the claim on the same name: %v %v", ok, err)
	}
	if err := claims.ReleaseIdentity(ctx, "org", "laptop", "fedcba9876543210", 0); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := claims.ClaimIdentity(ctx, "org", "laptop", "", 0); err != nil || !ok {
		t.Fatalf("the claim given back could not be taken again: %v %v", ok, err)
	}
}

// The machine door, where every Edge reports (thirteenth review), answers a report of a registration that has ended
// 409 and registers nothing; and a report that waited while an administrator disabled the device does not enable it.
func TestTheMachineDoorSettlesAReportOfARegistrationThatEnded(t *testing.T) {
	ledger := enrolledinventory.NewLedger()
	made, err := ledger.EnrollGroupForTenant("laptop", "org", "org", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	handler := http.NewServeMux()
	registerEnrolmentReportRoute(handler, ledger, nil, "", true, nil)
	do := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/enrolment-report",
			strings.NewReader(strings.Replace(body, "{", `{"tenant_id":"org",`, 1)))
		req.Header.Set("content-type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if _, _, err := ledger.AllowReenrolment("laptop", "org", "t"); err != nil {
		t.Fatal(err)
	}
	if code := do(`{"identity":"laptop","machine_ref":"machine-1","registration":"` + made.Registration + `","grant":0}`); code != http.StatusConflict {
		t.Fatalf("a report made under the permission before was answered %d", code)
	}
	if e, _ := ledger.EntryFor("laptop"); e.MachineRef != "" {
		t.Fatalf("it was recorded: %+v", e)
	}
	if code := do(`{"identity":"gone","registration":"` + made.Registration + `"}`); code != http.StatusConflict {
		t.Fatalf("a report of a registration of a name not registered was answered %d", code)
	}
	if _, ok := ledger.EntryFor("gone"); ok {
		t.Fatal("the name was registered again from a report of a registration that ended")
	}
	// Eleventh review: a report that waited while an administrator disabled the device does not enable it.
	if _, err := ledger.SetEnabledChecked("laptop", false, "t"); err != nil {
		t.Fatal(err)
	}
	if code := do(`{"identity":"laptop","machine_ref":"machine-1","registration":"` + made.Registration + `","grant":1}`); code != http.StatusConflict {
		t.Fatalf("a report for a disabled device was answered %d", code)
	}
	if e, _ := ledger.EntryFor("laptop"); e.Enabled || e.DeviceEnrolledAt != "" {
		t.Fatalf("a report enabled, or recorded, a device an administrator disabled: %+v", e)
	}
	if _, err := ledger.SetEnabledChecked("laptop", true, "t"); err != nil {
		t.Fatal(err)
	}
	if code := do(`{"identity":"laptop","machine_ref":"machine-1","registration":"` + made.Registration + `","grant":1}`); code != http.StatusNoContent {
		t.Fatalf("a report of the registration and permission in force was answered %d", code)
	}
	if e, _ := ledger.EntryFor("laptop"); e.DeviceEnrolledAt == "" || e.MachineRef != "machine-1" {
		t.Fatalf("a report at the machine door was not recorded as one: %+v", e)
	}
}

// Eleventh review, P1, on a real PostgreSQL: a control plane that read the ledger, whose row is then deleted or
// emptied, does not make the ledger again from what it holds.
func TestALedgerThatWasReadIsNotMadeAgainOnPostgres(t *testing.T) {
	for _, gone := range []string{`DELETE FROM cp_state_blobs WHERE store_key='enrolled_inventory'`,
		`UPDATE cp_state_blobs SET payload='{}' WHERE store_key='enrolled_inventory'`} {
		t.Run(gone[:6], func(t *testing.T) {
			db := stateRowTablesForTest(t)
			ctx := context.Background()
			a := enrolledinventory.NewLedger()
			if err := a.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
				t.Fatal(err)
			}
			if _, err := a.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "ring-1", "", "t", false); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(gone); err != nil {
				t.Fatal(err)
			}
			before := ledgerInTheDatabase(t, db)
			if _, _, err := a.SetGroup("laptop", "ring-2", "t"); err == nil {
				t.Fatal("a ledger gone from the database was made again")
			}
			if _, _, err := a.SetGroupContext(ctx, "laptop", "org", "ring-3", "t"); err == nil {
				t.Fatal("a ledger gone from the database was made again by a change read under its lock")
			}
			if ledgerInTheDatabase(t, db) != before {
				t.Fatal("the database was written")
			}
		})
	}
}
