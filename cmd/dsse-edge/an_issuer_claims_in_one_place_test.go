package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// Twelfth review of 2026-11-20, P1: an issuer that followed a control plane and was also given a database took its
// claims in the database's table, while the issuers beside it took theirs on the control plane's ledger. An issuer
// that follows a control plane takes every claim there, whatever else it holds; the table is for a deployment with
// no control plane.
func TestAnIssuerThatFollowsAControlPlaneClaimsThere(t *testing.T) {
	for _, c := range []struct {
		follows, database bool
		want              string
	}{
		{true, true, issuerClaimsWithItsControlPlane},
		{true, false, issuerClaimsWithItsControlPlane},
		{false, true, issuerClaimsInTheTable},
		{false, false, issuerClaimsNowhere},
	} {
		if got := whereAnIssuerClaims(c.follows, c.database); got != c.want {
			t.Errorf("an issuer that follows a control plane=%v, with a database=%v, claims at %q; want %q",
				c.follows, c.database, got, c.want)
		}
	}
}

// Twelfth review, P2: a later release's ledger that also carried a field named like the seed list's array was read
// as the array, and the start stopped, though the ledger reads it. A file with the ledger's `entries` is read by the
// ledger's reader only; a list of the older shape is read as before.
func TestALedgerIsReadAsTheLedgerWhateverElseItCarries(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "ledger.json")
	if err := os.WriteFile(ledger, []byte(`{"schema_version":"enrolled_inventory_state.v4",`+
		`"entries":{"printer":{"identity":"printer","enabled":true},"old":{"identity":"old","enabled":false}},`+
		`"enrolled_identities":{"count":1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := loadEnrolledInventory(ledger)
	if err != nil {
		t.Fatalf("a later release's ledger could not be read: %v", err)
	}
	if _, ok := set["printer"]; !ok || len(set) != 1 {
		t.Fatalf("the ledger was read as %v", set)
	}
	list := filepath.Join(dir, "list.json")
	if err := os.WriteFile(list, []byte(`{"enrolled_identities":["Laptop"," phone "]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if set, err := loadEnrolledInventory(list); err != nil || len(set) != 2 {
		t.Fatalf("a list of the older shape: %v %v", set, err)
	}
}

// Twelfth and eighteenth reviews, on a real PostgreSQL: an erasure took from an issuer's own table only the claims
// its own node had taken under its own name. The offers made as it started, written as "<node> (backfill)", and
// another node's claims, stayed, and the name made again could not use its first permission. An erasure takes them
// all — every claim of the incarnation it is of — and none of the organization made again; a release still gives
// back only what this node took.
func TestTheTableForgetsTheClaimsOfAnErasedOrganization(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	lifetimes := lifetimesForTest{"org": {Incarnation: "first"}}
	mine := claimTableForTest(t, db)
	mine.lifetimes = lifetimes
	other := postgresEnrolledIdentityClaims{db: db, nodeID: "another-issuer", lifetimes: lifetimes}
	if _, err := mine.BackfillClaims(ctx, []enrolledinventory.IdentityClaim{{TenantID: "org", Identity: "laptop", Grant: 0}}); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := other.ClaimIdentity(ctx, "org", "phone", "", 0); err != nil || !ok {
		t.Fatalf("the premise: another node's claim: %v %v", ok, err)
	}
	// A release gives back only this node's own claim.
	for _, id := range []string{"laptop", "phone"} {
		if err := mine.ReleaseIdentity(ctx, "org", id, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _, _ := mine.ClaimIdentity(ctx, "org", "phone", "", 0); ok {
		t.Fatal("a release gave back another node's claim")
	}
	// The organization is erased: every claim of its incarnation goes, whoever took it — but not one of the
	// organization made again, taken while the erasure ran.
	l := enrolledinventory.NewLedger()
	for _, id := range []string{"laptop", "phone", "tablet"} {
		if _, err := l.EnrollGroupForTenant(id, "org", "org", "", "", "t", false); err != nil {
			t.Fatal(err)
		}
	}
	l.SetIdentityClaimer(claimsTakenDuringTheErasure{postgresEnrolledIdentityClaims: mine, during: func() {
		lifetimes["org"] = organizationLifetime{Incarnation: "second"}
		if ok, _, err := other.ClaimIdentity(ctx, "org", "tablet", "", 0); err != nil || !ok {
			t.Fatalf("the premise: the name made again is claimed during the erasure: %v %v", ok, err)
		}
	}})
	if _, err := l.RemoveTenantContext(enrolledinventory.ErasingTheIncarnation(ctx, "first"), "org"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"laptop", "phone"} {
		if ok, _, err := mine.ClaimIdentity(ctx, "org", id, "", 0); err != nil || !ok {
			t.Fatalf("%s, made again after its organization was erased, could not use its first permission: %v %v", id, ok, err)
		}
	}
	if ok, _, err := mine.ClaimIdentity(ctx, "org", "tablet", "", 0); err != nil || ok {
		t.Fatalf("the claim of the organization made again was taken with the erased ones: %v %v", ok, err)
	}
}

// lifetimesForTest is an organization registry's answer of which incarnation each organization is in.
type lifetimesForTest map[string]organizationLifetime

func (l lifetimesForTest) OrganizationLifetime(_ context.Context, tenantID string) (organizationLifetime, error) {
	return l[tenantID], nil
}

// claimsTakenDuringTheErasure is the issuers' table, with a claim taken by another issuer between the erasure of the
// ledger and the table's.
type claimsTakenDuringTheErasure struct {
	postgresEnrolledIdentityClaims
	during func()
}

func (c claimsTakenDuringTheErasure) ForgetTheClaimsOfAnIncarnation(ctx context.Context, tenantID, incarnation string) error {
	c.during()
	return c.postgresEnrolledIdentityClaims.ForgetTheClaimsOfAnIncarnation(ctx, tenantID, incarnation)
}

// The start asks whereAnIssuerClaims whether this node follows a control plane, and nothing else decides it.
func TestTheStartAsksWhereAnIssuerClaims(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "switch whereAnIssuerClaims(remote != nil, cpStateBlobDB != nil) {") {
		t.Fatal("the start does not choose an issuer's claim store by whereAnIssuerClaims")
	}
}

// Fourteenth to eighteenth reviews, on a real PostgreSQL: an erasure run again after it could not take the claims,
// or re-sent after it completed, took a claim of the organization made again. An erasure takes the claims of its
// incarnation, however often it runs, and the incarnation of the organization made again is another.
func TestAnErasureOfOneIncarnationTakesItsClaimsOnPostgres(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	lifetimes := lifetimesForTest{"org": {Incarnation: "first"}}
	table := claimTableForTest(t, db)
	table.lifetimes = lifetimes
	l := enrolledinventory.NewLedger()
	if _, err := l.EnrollGroupForTenant("laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := table.ClaimIdentity(ctx, "org", "laptop", "", 0); err != nil || !ok {
		t.Fatalf("the premise: %v %v", ok, err)
	}
	erasing := enrolledinventory.ErasingTheIncarnation(ctx, "first")
	failing := &claimsWhoseErasureFails{postgresEnrolledIdentityClaims: table, fail: true}
	l.SetIdentityClaimer(failing)
	if _, err := l.RemoveTenantContext(erasing, "org"); !errors.Is(err, enrolledinventory.ErrClaimsNotForgotten) {
		t.Fatalf("the premise: the claims were not taken: %v", err)
	}
	lifetimes["org"] = organizationLifetime{Incarnation: "second"} // made again
	if ok, _, err := table.ClaimIdentity(ctx, "org", "tablet", "", 0); err != nil || !ok {
		t.Fatalf("the premise: the name made again is claimed: %v %v", ok, err)
	}
	failing.fail = false
	for run := 0; run < 2; run++ { // run again, and re-sent after it completed
		if _, err := l.RemoveTenantContext(erasing, "org"); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _, _ := table.ClaimIdentity(ctx, "org", "laptop", "", 0); !ok {
		t.Fatal("the erasure run again left the claim of the incarnation it erased")
	}
	if ok, _, _ := table.ClaimIdentity(ctx, "org", "tablet", "", 0); ok {
		t.Fatal("the erasure run again took the claim of the organization made again")
	}
	// A claim in the erased incarnation that arrives late is refused.
	late := postgresEnrolledIdentityClaims{db: db, nodeID: "a-late-issuer", lifetimes: lifetimesForTest{"org": {Incarnation: "first"}}}
	if ok, _, err := late.ClaimIdentity(ctx, "org", "printer", "", 0); ok || !errors.Is(err, errTheIncarnationIsClosed) {
		t.Fatalf("a claim in the erased incarnation was taken: %v %v", ok, err)
	}
	// The deletion of the organization made again is of its own incarnation.
	l.SetIdentityClaimer(table)
	if _, err := l.RemoveTenantContext(enrolledinventory.ErasingTheIncarnation(ctx, "second"), "org"); err != nil {
		t.Fatal(err)
	}
	if n, err := table.ClaimsOfAnIncarnation(ctx, "org", "second"); n != 0 || err != nil {
		t.Fatalf("the erasure of the second incarnation left its claim: %d %v", n, err)
	}
	// And made a third time, the name takes its first permission again.
	table.lifetimes = lifetimesForTest{"org": {Incarnation: "third"}}
	if ok, _, err := table.ClaimIdentity(ctx, "org", "tablet", "", 0); !ok || err != nil {
		t.Fatalf("the name, in the organization made a third time, could not use its first permission: %v %v", ok, err)
	}
}

// databaseNowForTest is the database's clock, the one claims are stamped with.
func databaseNowForTest(t *testing.T, db *sql.DB) time.Time {
	t.Helper()
	var now time.Time
	if err := db.QueryRow(`SELECT now()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now
}

// Fifteenth, sixteenth and eighteenth reviews of 2026-11-20, P1, on a real PostgreSQL: a purge run again — after
// another of its steps failed, or re-sent after it completed — took a claim taken since, and what remained was counted
// by organization alone. The purge takes the claims of the incarnation its deletion names; a deletion that names
// none takes and counts no claim, and says so.
func TestAPurgeTakesTheIncarnationItsDeletionNames(t *testing.T) {
	ctx := context.Background()
	db := stateRowTablesForTest(t)
	lifetimes := lifetimesForTest{}
	table := claimTableForTest(t, db)
	table.lifetimes = lifetimes
	ledger := enrolledinventory.NewLedger()
	const tenant = "erased-org"
	lifetimes[tenant] = organizationLifetime{Incarnation: "first"}
	if _, err := ledger.EnrollGroupForTenant("old", tenant, tenant, "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := table.ClaimIdentity(ctx, tenant, "old", "", 0); !ok || err != nil {
		t.Fatalf("the premise: %v %v", ok, err)
	}
	ledger.SetIdentityClaimer(claimsTakenDuringTheErasure{postgresEnrolledIdentityClaims: table, during: func() {
		lifetimes[tenant] = organizationLifetime{Incarnation: "second"} // made again while the purge runs
		if ok, _, err := table.ClaimIdentity(ctx, tenant, "new", "", 0); !ok || err != nil {
			t.Fatalf("the premise: a claim of the organization made again: %v %v", ok, err)
		}
	}})
	// Another organization's deletion is in the list too: it is not this one's.
	recorded := []tenantDeletion{{TenantID: "another-org", Incarnation: "theirs"}, {TenantID: tenant, Incarnation: "first"}}
	run := func(deletions []tenantDeletion) adminTenantPurgeResult {
		return purgeAdminTenantData(erasingTheRecordedDeletion(ctx, deletions, tenant), "test", tenant, db, nil, nil, ledger, nil, nil, "", nil, nil, adminTenantExtraStores{}, nil, time.Now())
	}
	claimed := func(identity string) int {
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM enrolled_identity_claims WHERE tenant_id = $1 AND identity = $2", tenant, identity).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	first := run(recorded)
	if !first.Complete || len(first.Failures) != 0 || claimed("old") != 0 || claimed("new") != 1 {
		t.Fatalf("the first purge: complete=%v failures=%v old=%d new=%d", first.Complete, first.Failures, claimed("old"), claimed("new"))
	}
	// Run again while the deletion is recorded, re-sent once its record went with it, re-sent as a deletion of an
	// organization already gone (which names no incarnation), and with another organization's deletion alone.
	ledger.SetIdentityClaimer(table)
	for _, deletions := range [][]tenantDeletion{recorded, nil, {{TenantID: tenant}}, {{TenantID: "another-org", Incarnation: "theirs"}}} {
		again := run(deletions)
		if claimed("new") != 1 || !again.Complete {
			t.Fatalf("a purge run again (%v): complete=%v failures=%v new=%d", deletions, again.Complete, again.Failures, claimed("new"))
		}
		if len(deletions) != 2 && !strings.Contains(strings.Join(again.Remaining.NotCounted, " "), "enrolled_identity_claims — the deletion recorded") {
			t.Fatalf("a purge whose deletion names no incarnation did not say its claims were not counted: %v", again.Remaining.NotCounted)
		}
	}
	// The organization made again and deleted again: its deletion names its own incarnation, and its claims are taken.
	again := run([]tenantDeletion{{TenantID: tenant, Incarnation: "second"}})
	if claimed("new") != 0 || !again.Complete {
		t.Fatalf("the deletion of the organization made again: complete=%v new=%d", again.Complete, claimed("new"))
	}
	// And a purge given no deletion at all, as a caller that forgot, takes none.
	lifetimes[tenant] = organizationLifetime{Incarnation: "third"}
	if ok, _, err := table.ClaimIdentity(ctx, tenant, "later", "", 0); !ok || err != nil {
		t.Fatalf("the premise: %v %v", ok, err)
	}
	_ = purgeAdminTenantData(ctx, "test", tenant, db, nil, nil, ledger, nil, nil, "", nil, nil, adminTenantExtraStores{}, nil, time.Now())
	if claimed("later") != 1 {
		t.Fatal("a purge given no deletion took a claim")
	}
}

// claimsWhoseErasureFails is the issuers' table, whose erasure fails while fail is set.
type claimsWhoseErasureFails struct {
	postgresEnrolledIdentityClaims
	fail bool
}

func (c *claimsWhoseErasureFails) ForgetTheClaimsOfAnIncarnation(ctx context.Context, tenantID, incarnation string) error {
	if c.fail {
		return errors.New("connection refused")
	}
	return c.postgresEnrolledIdentityClaims.ForgetTheClaimsOfAnIncarnation(ctx, tenantID, incarnation)
}
