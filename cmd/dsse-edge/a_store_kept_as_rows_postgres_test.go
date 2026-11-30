package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	migrationstore "github.com/lantern-networks/dsse-core/migrations"
)

func stateRowTablesForTest(t *testing.T) *sql.DB {
	t.Helper()
	db := stateBlobTableForTest(t, true)
	drop := func() {
		_, _ = db.Exec(`DROP TABLE IF EXISTS cp_state_rows`)
		_, _ = db.Exec(`DROP TABLE IF EXISTS cp_state_row_stores`)
	}
	drop()
	t.Cleanup(drop)
	ddl, err := os.ReadFile("../../migrations/063_state_rows.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range migrationstore.SplitSQLStatements(string(ddl)) {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%v\n%s", err, statement)
		}
	}
	return db
}

// The store of a release that only knows the snapshot: the same row, none of the rest.
type snapshotOnlyForTest struct{ p postgresBlobPersister }

func (o snapshotOnlyForTest) Load() ([]byte, error) { return o.p.Load() }
func (o snapshotOnlyForTest) Save(b []byte) error   { return o.p.Save(b) }
func (o snapshotOnlyForTest) UpdateContext(ctx context.Context, f func([]byte) ([]byte, error)) error {
	return o.p.UpdateContext(ctx, f)
}

func countOf(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOneDestinationIsOneRowInTheDatabase(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	leader, standby := catalogOn(t, db), catalogOn(t, db)
	for i := 0; i < 200; i++ {
		destinationOn(t, leader, fmt.Sprintf("d%03d", i), fmt.Sprintf("10.0.0.%d", i+1))
	}
	if err := leader.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='asset_catalog' AND kind='endpoint'`); got != 200 {
		t.Fatalf("%d destinations were moved, want 200", got)
	}
	var snapshot []byte
	if err := db.QueryRow(`SELECT payload FROM cp_state_blobs WHERE store_key='asset_catalog'`).Scan(&snapshot); err != nil || string(snapshot) != stateSnapshotMovedToRows {
		t.Fatalf("the snapshot's place holds %q (%v)", snapshot, err)
	}
	before := countOf(t, db, `SELECT version FROM cp_state_row_stores WHERE store_key='asset_catalog'`)
	destinationOn(t, leader, "one-more", "10.9.9.9")
	after := countOf(t, db, `SELECT version FROM cp_state_row_stores WHERE store_key='asset_catalog'`)
	if after != before+1 {
		t.Fatalf("the version went from %d to %d for one write", before, after)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='asset_catalog' AND version=$1`, after); got != 2 {
		t.Fatalf("adding one destination wrote %d rows, want two: the destination and its name", got)
	}
	// The standby still believes it is a snapshot. It follows.
	if err := standby.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := len(destinationNames(standby)); got != 201 || standby.KeptAs() != "rows" {
		t.Fatalf("the standby holds %d destinations, kept as %q", got, standby.KeptAs())
	}
	// A write through the standby's store, and a removal, reach the leader as rows changed.
	destinationOn(t, standby, "from-standby", "10.9.9.8")
	var id string
	for _, e := range leader.ListEndpoints("tenant_x") {
		if e.Alias == "d000" {
			id = e.ID
		}
	}
	if _, err := standby.DeleteEndpointContext(ctx, "tenant_x", id); err != nil {
		t.Fatal(err)
	}
	if err := leader.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := len(destinationNames(leader)); got != 201 {
		t.Fatalf("the leader holds %d destinations after one was added and one removed elsewhere, want 201", got)
	}
	if got := len(destinationNames(catalogOn(t, db))); got != 201 {
		t.Fatalf("a control plane starting now reads %d destinations, want 201", got)
	}
}

func TestAReleaseThatOnlyKnowsTheSnapshotRefusesTheMovedStoreAndReadsItMovedBack(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	previous := assetcatalog.NewStore()
	only := snapshotOnlyForTest{postgresBlobPersister{db: db, key: "asset_catalog"}}
	if err := previous.SetPersister(only); err != nil {
		t.Fatal(err)
	}
	destinationOn(t, previous, "before", "10.0.0.1")
	current := catalogOn(t, db)
	if err := current.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	destinationOn(t, current, "after", "10.0.0.2")
	if err := previous.RefreshShared(); !errors.Is(err, assetcatalog.ErrPersistence) {
		t.Fatalf("the previous release read the moved store: %v", err)
	}
	if _, err := previous.UpsertEndpointContext(ctx, assetcatalog.Endpoint{TenantID: "tenant_x", Alias: "stale", Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: "10.0.0.3"}); !errors.Is(err, assetcatalog.ErrPersistence) {
		t.Fatalf("the previous release wrote over the moved store: %v", err)
	}
	if err := assetcatalog.NewStore().SetPersister(only); !errors.Is(err, assetcatalog.ErrPersistence) {
		t.Fatalf("the previous release started on the moved store: %v", err)
	}
	if err := current.KeepAsSnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if err := previous.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := destinationNames(previous); len(got) != 2 {
		t.Fatalf("the previous release reads %v after the store was moved back", got)
	}
	// Moving twice in either direction changes nothing.
	if err := current.KeepAsSnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if err := current.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	if err := current.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	if got := destinationNames(catalogOn(t, db)); len(got) != 2 {
		t.Fatalf("after the moves the store holds %v", got)
	}
}

// The same administrator's actions, on a catalog kept as rows by two control planes and on one kept as a
// snapshot, in one database.
func TestRowsInTheDatabaseHoldWhatTheSnapshotHolds(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	a, a2 := catalogOn(t, db), catalogOn(t, db)
	b := assetcatalog.NewStore()
	if err := b.SetPersister(postgresBlobPersister{db: db, key: "asset_catalog_as_snapshot"}); err != nil {
		t.Fatal(err)
	}
	if err := a.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(7))
	var ids []string
	for step := 0; step < 250; step++ {
		w := a
		if r.Intn(3) == 0 {
			w = a2
		}
		name := fmt.Sprintf("n%d", r.Intn(15))
		var ea, eb error
		switch pick := r.Intn(9); {
		case pick <= 3:
			e := assetcatalog.Endpoint{TenantID: "tenant_x", Alias: name, Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: fmt.Sprintf("10.0.%d.%d", r.Intn(4), r.Intn(250))}
			var sa, sb assetcatalog.Endpoint
			sa, ea = w.UpsertEndpointContext(ctx, e)
			sb, eb = b.UpsertEndpointContext(ctx, e)
			if ea == nil && eb == nil {
				if sa.ID != sb.ID || sa.Alias != sb.Alias {
					t.Fatalf("step %d: stored as %q/%q and %q/%q", step, sa.ID, sa.Alias, sb.ID, sb.Alias)
				}
				ids = append(ids, sa.ID)
			}
		case pick == 4 && len(ids) > 0:
			id := ids[r.Intn(len(ids))]
			_, ea = w.DeleteEndpointContext(ctx, "tenant_x", id)
			_, eb = b.DeleteEndpointContext(ctx, "tenant_x", id)
		case pick == 5:
			g := assetcatalog.Group{TenantID: "tenant_x", Alias: "g" + name}
			if len(ids) > 0 {
				g.StaticMembers = []string{ids[r.Intn(len(ids))]}
			}
			_, ea = w.UpsertGroupContext(ctx, g)
			_, eb = b.UpsertGroupContext(ctx, g)
		case pick == 6:
			v := assetcatalog.Service{TenantID: "tenant_x", Alias: "s" + name, Ports: []assetcatalog.PortProto{{Protocol: "tcp", Port: 1000 + r.Intn(50)}}}
			_, ea = w.UpsertServiceContext(ctx, v)
			_, eb = b.UpsertServiceContext(ctx, v)
		case pick == 7 && r.Intn(5) == 0:
			if ea = w.KeepAsSnapshot(ctx); ea == nil {
				ea = a.KeepAsRows(ctx)
			}
		default:
			ea, eb = w.RefreshShared(), b.RefreshShared()
		}
		if (ea == nil) != (eb == nil) {
			t.Fatalf("step %d: one refused and the other did not: %v / %v", step, ea, eb)
		}
		for _, s := range []*assetcatalog.Store{a, a2} {
			if err := s.RefreshShared(); err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(s.ListEndpoints("tenant_x")) != fmt.Sprint(b.ListEndpoints("tenant_x")) ||
				fmt.Sprint(s.ListGroups("tenant_x")) != fmt.Sprint(b.ListGroups("tenant_x")) ||
				fmt.Sprint(s.ListServices("tenant_x")) != fmt.Sprint(b.ListServices("tenant_x")) {
				t.Fatalf("step %d: a control plane on rows and the one on a snapshot hold different catalogs", step)
			}
		}
	}
}

// A removed record is remembered for a while and then cleared away. A control plane that was away for longer
// reads every record instead, and holds what the others hold.
func TestAControlPlaneFarBehindReadsEverythingAgain(t *testing.T) {
	remembered, every := stateRowsRemovalsRemembered, stateRowsClearedEvery
	stateRowsRemovalsRemembered, stateRowsClearedEvery = 6, 2
	t.Cleanup(func() { stateRowsRemovalsRemembered, stateRowsClearedEvery = remembered, every })
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	leader := catalogOn(t, db)
	if err := leader.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	destinationOn(t, leader, "stays", "10.0.0.1")
	destinationOn(t, leader, "goes", "10.0.0.2")
	away := catalogOn(t, db)
	near := catalogOn(t, db)
	var goes string
	for _, e := range leader.ListEndpoints("tenant_x") {
		if e.Alias == "goes" {
			goes = e.ID
		}
	}
	if _, err := leader.DeleteEndpointContext(ctx, "tenant_x", goes); err != nil {
		t.Fatal(err)
	}
	if err := near.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		destinationOn(t, leader, fmt.Sprintf("later-%02d", i), fmt.Sprintf("10.0.1.%d", i+1))
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='asset_catalog' AND deleted`); got != 0 {
		t.Fatalf("%d removed records are still kept after their time", got)
	}
	for name, s := range map[string]*assetcatalog.Store{"away": away, "near": near} {
		if err := s.RefreshShared(); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(destinationNames(s)) != fmt.Sprint(destinationNames(leader)) {
			t.Fatalf("the control plane that was %s holds %v, the leader %v", name, destinationNames(s), destinationNames(leader))
		}
	}
}

// An erased organization leaves no row in the database, the notes of earlier removals included.
func TestAnErasedOrganizationLeavesNoRowInTheDatabase(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	one, two := catalogOn(t, db), catalogOn(t, db)
	if err := one.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	destinationOn(t, one, "stays", "10.0.0.1")
	leaving := func(name, address string) assetcatalog.Endpoint {
		e, err := one.UpsertEndpointContext(ctx, assetcatalog.Endpoint{TenantID: "tenant_leaving", Alias: name, Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: address})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	gone := leaving("their-database", "10.7.0.1")
	leaving("their-other", "10.7.0.2")
	if err := two.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if _, err := one.DeleteEndpointContext(ctx, "tenant_leaving", gone.ID); err != nil {
		t.Fatal(err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE tenant_id='tenant_leaving' AND deleted`); got == 0 {
		t.Fatal("the removal left no note; this test would prove nothing")
	}
	if _, err := one.RemoveTenantContext(ctx, "tenant_leaving"); err != nil {
		t.Fatal(err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE tenant_id='tenant_leaving'`); got != 0 {
		t.Fatalf("%d rows of the erased organization are still in the database", got)
	}
	for _, s := range []*assetcatalog.Store{one, two, catalogOn(t, db)} {
		if err := s.RefreshShared(); err != nil {
			t.Fatal(err)
		}
		if n, _ := s.CountTenantRecords("tenant_leaving"); n != 0 {
			t.Fatalf("a control plane still holds %d records of the erased organization", n)
		}
		if got := destinationNames(s); len(got) != 1 {
			t.Fatalf("a control plane holds %v of the other organization", got)
		}
	}
}

// Found in review: a catalog nothing was ever written to, told to be kept the way it already is, was left
// holding the empty object made to carry the lock — which no control plane reads as a catalog.
func TestACatalogNeverWrittenStaysReadableWhateverItIsToldToBeKeptAs(t *testing.T) {
	for _, moves := range [][]string{{"snapshot"}, {"snapshot", "snapshot"}, {"rows"}, {"rows", "rows"}, {"rows", "snapshot"}, {"snapshot", "rows", "snapshot", "snapshot"}} {
		db := stateRowTablesForTest(t)
		ctx := context.Background()
		s := catalogOn(t, db)
		for _, to := range moves {
			var err error
			if to == "rows" {
				err = s.KeepAsRows(ctx)
			} else {
				err = s.KeepAsSnapshot(ctx)
			}
			if err != nil {
				t.Fatalf("%v: keeping as %s: %v", moves, to, err)
			}
			if got := s.KeptAs(); got != to {
				t.Fatalf("%v: kept as %q after being told %q", moves, got, to)
			}
			if err := s.RefreshShared(); err != nil {
				t.Fatalf("%v: the same control plane cannot read the catalog after %s: %v", moves, to, err)
			}
			other := catalogOn(t, db) // fails the test if a control plane cannot start on it
			if got := other.KeptAs(); got != to {
				t.Fatalf("%v: a control plane starting now finds it kept as %q, want %q", moves, got, to)
			}
		}
		destinationOn(t, s, "first", "10.0.0.1")
		if got := destinationNames(catalogOn(t, db)); len(got) != 1 {
			t.Fatalf("%v: after the first write the catalog holds %v", moves, got)
		}
		if moves[len(moves)-1] == "snapshot" {
			only := assetcatalog.NewStore()
			if err := only.SetPersister(snapshotOnlyForTest{postgresBlobPersister{db: db, key: "asset_catalog"}}); err != nil {
				t.Fatalf("%v: a release that only reads the snapshot cannot start: %v", moves, err)
			}
		}
	}
}

// Found in review: going back left every organization's records in the rows, where a release that only reads
// the snapshot can neither see nor erase them.
func TestGoingBackToASnapshotLeavesNoRowsInTheDatabase(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	s := catalogOn(t, db)
	if err := s.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertEndpointContext(ctx, assetcatalog.Endpoint{TenantID: "tenant_leaving", Alias: "their-database", Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: "10.7.0.1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.KeepAsSnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows`); got != 0 {
		t.Fatalf("%d rows remain after the catalog went back to a snapshot", got)
	}
	previous := assetcatalog.NewStore()
	if err := previous.SetPersister(snapshotOnlyForTest{postgresBlobPersister{db: db, key: "asset_catalog"}}); err != nil {
		t.Fatal(err)
	}
	if n, err := previous.RemoveTenantContext(ctx, "tenant_leaving"); err != nil || n == 0 {
		t.Fatalf("the earlier release erased %d records (%v)", n, err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_blobs WHERE store_key='asset_catalog' AND position('their-database' in convert_from(payload, 'UTF8')) > 0`); got != 0 {
		t.Fatal("the erased organization is still in the database")
	}
	// And forward again: the rows are written from the snapshot as it now is.
	if err := s.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE tenant_id='tenant_leaving'`); got != 0 {
		t.Fatalf("%d rows of the erased organization came back with the move to rows", got)
	}
}

// Found in the second review. A database an earlier build of this release went back to a snapshot in still
// holds every organization's rows, and one in which that build was told to keep an unwritten catalog as it was
// holds an empty object where the snapshot goes. This build starts on both, and being told to keep the catalog
// as a snapshot makes that true of the whole database.
func TestWhatAnEarlierBuildLeftInTheDatabaseIsPutRight(t *testing.T) {
	ctx := context.Background()

	// Rows left behind beside a snapshot that is in force.
	db := stateRowTablesForTest(t)
	s := catalogOn(t, db)
	if _, err := s.UpsertEndpointContext(ctx, assetcatalog.Endpoint{TenantID: "tenant_leaving", Alias: "their-database", Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: "10.7.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cp_state_row_stores (store_key, authority, version, floor) VALUES ('asset_catalog','snapshot',7,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version) VALUES
		('asset_catalog','endpoint','tenant_leaving','ep-1','{"id":"ep-1","tenant_id":"tenant_leaving","alias":"their-database","kind":"network","source":"manual"}',7),
		('asset_catalog','alias','tenant_leaving','their-database','"ep-1"',7)`); err != nil {
		t.Fatal(err)
	}
	fresh := catalogOn(t, db)
	if fresh.KeptAs() != "snapshot" {
		t.Fatalf("kept as %q", fresh.KeptAs())
	}
	if err := fresh.KeepAsSnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows`); got != 0 {
		t.Fatalf("%d rows of a store kept as a snapshot remain after it was told to be kept so", got)
	}
	if _, err := fresh.RemoveTenantContext(ctx, "tenant_leaving"); err != nil {
		t.Fatal(err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_blobs WHERE store_key='asset_catalog' AND position('their-database' in convert_from(payload, 'UTF8')) > 0`); got != 0 {
		t.Fatal("the erased organization is still in the database")
	}

	// An empty object where the snapshot goes.
	for _, authority := range []string{"", "snapshot"} {
		db := stateRowTablesForTest(t)
		if err := (postgresBlobPersister{db: db, key: "asset_catalog"}).Save([]byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if authority != "" {
			if _, err := db.Exec(`INSERT INTO cp_state_row_stores (store_key, authority) VALUES ('asset_catalog', $1)`, authority); err != nil {
				t.Fatal(err)
			}
		}
		started := catalogOn(t, db) // fails the test if a control plane cannot start on it
		if err := started.KeepAsSnapshot(ctx); err != nil {
			t.Fatal(err)
		}
		if got := countOf(t, db, `SELECT count(*) FROM cp_state_blobs WHERE store_key='asset_catalog'`); got != 0 {
			t.Fatalf("the empty object is still stored after the catalog was told to be kept as a snapshot")
		}
		if err := started.RefreshShared(); err != nil {
			t.Fatal(err)
		}
		destinationOn(t, started, "first", "10.0.0.1")
		only := assetcatalog.NewStore()
		if err := only.SetPersister(snapshotOnlyForTest{postgresBlobPersister{db: db, key: "asset_catalog"}}); err != nil {
			t.Fatalf("a release that only reads the snapshot cannot start after the first write: %v", err)
		}
		// And to rows from the same state.
		db = stateRowTablesForTest(t)
		if err := (postgresBlobPersister{db: db, key: "asset_catalog"}).Save([]byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		moved := catalogOn(t, db)
		if err := moved.KeepAsRows(ctx); err != nil {
			t.Fatal(err)
		}
		destinationOn(t, moved, "first", "10.0.0.1")
		if got := destinationNames(catalogOn(t, db)); len(got) != 1 {
			t.Fatalf("after moving an unwritten catalog to rows it holds %v", got)
		}
	}
}

// Found in the third review, in a real database: rows beside a snapshot that cannot be read are kept and the
// request says what is wrong; an empty object left after a control plane started does not stop its next write;
// and a move's limit sits inside what the leader's session allows one statement.
func TestTheThirdReviewsDatabaseStates(t *testing.T) {
	ctx := context.Background()
	db := stateRowTablesForTest(t)
	s := catalogOn(t, db)
	destinationOn(t, s, "kept", "10.0.0.1")
	if _, err := db.Exec(`INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version) VALUES ('asset_catalog','alias','tenant_x','left-over','"ep-9"',3)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE cp_state_blobs SET payload='{"endpoints":"this is not a catalog"}' WHERE store_key='asset_catalog'`); err != nil {
		t.Fatal(err)
	}
	if err := s.KeepAsSnapshot(ctx); !errors.Is(err, assetcatalog.ErrSnapshotUnreadable) {
		t.Fatalf("keeping an unreadable snapshot as the catalog answered %v", err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows`); got != 1 {
		t.Fatalf("%d rows remain beside an unreadable snapshot, want the one that was there", got)
	}

	db = stateRowTablesForTest(t)
	running := catalogOn(t, db)
	if err := (postgresBlobPersister{db: db, key: "asset_catalog"}).Save([]byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	destinationOn(t, running, "first", "10.0.0.1")
	if got := destinationNames(catalogOn(t, db)); len(got) != 1 {
		t.Fatalf("after the first write the catalog holds %v", got)
	}

	if limit := stateMoveLimit(); limit >= leaderSessionStatementCeiling || limit < cpStateBlobDBTimeout {
		t.Fatalf("a move may take %s and the leader's session ends a statement at %s", limit, leaderSessionStatementCeiling)
	}
}

// Found in the fourth review. With the catalog kept as a snapshot and rows left beside it, the snapshot is
// restored in four states and the operator re-specifies the form. Rows are removed only beside a snapshot
// that reads as a catalog; a snapshot that is missing or empty does not make the store "never written" while
// its rows hold records.
func TestRowsBesideASnapshotThatIsMissingOrEmptyAreKept(t *testing.T) {
	ctx := context.Background()
	for state, restore := range map[string]string{
		"a snapshot that reads as a catalog": ``,
		"a snapshot without its lists":       `UPDATE cp_state_blobs SET payload='{"seq":3}' WHERE store_key='asset_catalog'`,
		"no snapshot row":                    `DELETE FROM cp_state_blobs WHERE store_key='asset_catalog'`,
		"an empty object":                    `UPDATE cp_state_blobs SET payload='{}' WHERE store_key='asset_catalog'`,
	} {
		db := stateRowTablesForTest(t)
		running := catalogOn(t, db)
		for _, tenant := range []string{"tenant_one", "tenant_two"} {
			if _, err := running.UpsertEndpointContext(ctx, assetcatalog.Endpoint{TenantID: tenant, Alias: "db", Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: "10.0.0.1"}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.Exec(`INSERT INTO cp_state_row_stores (store_key, authority, version, floor) VALUES ('asset_catalog','snapshot',5,1)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version) VALUES
			('asset_catalog','endpoint','tenant_one','ep-1','{"id":"ep-1","tenant_id":"tenant_one","alias":"db","kind":"network","source":"manual"}',5),
			('asset_catalog','alias','tenant_one','db','"ep-1"',5),
			('asset_catalog','endpoint','tenant_two','ep-2','{"id":"ep-2","tenant_id":"tenant_two","alias":"db","kind":"network","source":"manual"}',5),
			('asset_catalog','alias','tenant_two','db','"ep-2"',5)`); err != nil {
			t.Fatal(err)
		}
		if restore != "" {
			if _, err := db.Exec(restore); err != nil {
				t.Fatal(err)
			}
		}
		for _, move := range []struct {
			to   string
			call func(context.Context) error
		}{{"snapshot", running.KeepAsSnapshot}, {"rows", running.KeepAsRows}} {
			err := move.call(ctx)
			rows := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='asset_catalog' AND NOT deleted`)
			if restore == "" {
				if err != nil {
					t.Fatalf("%s, kept as %s: %v", state, move.to, err)
				}
				if move.to == "snapshot" && rows != 0 {
					t.Fatalf("%s: %d rows remain beside a snapshot that holds everything", state, rows)
				}
				continue
			}
			if !errors.Is(err, assetcatalog.ErrSnapshotUnreadable) {
				t.Fatalf("%s, told to keep as %s: answered %v, want that the snapshot cannot be used", state, move.to, err)
			}
			if rows != 4 {
				t.Fatalf("%s, told to keep as %s: %d of the 4 rows remain", state, move.to, rows)
			}
		}
	}

	// A database that really was never written — the empty object and no records — is still put right.
	db := stateRowTablesForTest(t)
	if err := (postgresBlobPersister{db: db, key: "asset_catalog"}).Save([]byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cp_state_row_stores (store_key, authority, version, floor) VALUES ('asset_catalog','snapshot',5,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version, deleted) VALUES ('asset_catalog','alias','tenant_one','gone','null',5,true)`); err != nil {
		t.Fatal(err)
	}
	empty := catalogOn(t, db)
	if err := empty.KeepAsSnapshot(ctx); err != nil {
		t.Fatalf("a database never written, told to keep its catalog as a snapshot: %v", err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_blobs WHERE store_key='asset_catalog'`) + countOf(t, db, `SELECT count(*) FROM cp_state_rows`); got != 0 {
		t.Fatalf("%d rows remain in a database that was never written", got)
	}
}

// Found in the fifth review, as the operator did it: the snapshot is lost while two organizations' records are
// held as rows; the control plane is restarted; a destination is added; the form is re-specified. No order of
// those gets past the rows, and a snapshot that is an empty object with space around it is the same thing to
// the database as to the catalog.
func TestNoOrderOfRestartsAndRequestsWritesOverRowsThatHoldRecords(t *testing.T) {
	ctx := context.Background()
	for state, lose := range map[string]string{
		"no snapshot row":                      `DELETE FROM cp_state_blobs WHERE store_key='asset_catalog'`,
		"an empty object":                      `UPDATE cp_state_blobs SET payload='{}' WHERE store_key='asset_catalog'`,
		"an empty object with space around it": `UPDATE cp_state_blobs SET payload=convert_to(' {}' || chr(10), 'UTF8') WHERE store_key='asset_catalog'`,
	} {
		db := stateRowTablesForTest(t)
		running := catalogOn(t, db)
		destinationOn(t, running, "kept", "10.0.0.1")
		if _, err := db.Exec(`INSERT INTO cp_state_row_stores (store_key, authority, version, floor) VALUES ('asset_catalog','snapshot',5,1)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version) VALUES
			('asset_catalog','endpoint','tenant_one','ep-1','{"id":"ep-1","tenant_id":"tenant_one","alias":"db","kind":"network","source":"manual"}',5),
			('asset_catalog','alias','tenant_one','db','"ep-1"',5),
			('asset_catalog','endpoint','tenant_two','ep-2','{"id":"ep-2","tenant_id":"tenant_two","alias":"db","kind":"network","source":"manual"}',5),
			('asset_catalog','alias','tenant_two','db','"ep-2"',5)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(lose); err != nil {
			t.Fatal(err)
		}
		rows := func() int {
			return countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='asset_catalog' AND NOT deleted`)
		}

		// A control plane restarted now does not open the store as empty.
		restarted := assetcatalog.NewStore()
		if err := restarted.SetPersister(postgresBlobPersister{db: db, key: "asset_catalog"}); !errors.Is(err, assetcatalog.ErrPersistence) {
			t.Fatalf("%s: a restarted control plane opened the store: %v", state, err)
		}
		// The one that was running is refused the ordinary write, by whichever way it writes.
		if _, err := running.UpsertEndpointContext(ctx, assetcatalog.Endpoint{TenantID: "tenant_x", Alias: "new", Kind: assetcatalog.KindNetwork, Source: assetcatalog.SourceManual, Address: "10.0.0.2"}); !errors.Is(err, assetcatalog.ErrPersistence) {
			t.Fatalf("%s: an ordinary write went over a lost snapshot: %v", state, err)
		}
		only := assetcatalog.NewStore() // a release without the number, and so by the other write
		_ = only
		if err := running.KeepAsSnapshot(ctx); !errors.Is(err, assetcatalog.ErrSnapshotUnreadable) {
			t.Fatalf("%s: told to keep it as a snapshot: %v", state, err)
		}
		if err := running.KeepAsRows(ctx); !errors.Is(err, assetcatalog.ErrSnapshotUnreadable) {
			t.Fatalf("%s: told to keep it as rows: %v", state, err)
		}
		if got := rows(); got != 4 {
			t.Fatalf("%s: %d of the 4 rows remain", state, got)
		}
		var payload []byte
		err := db.QueryRow(`SELECT payload FROM cp_state_blobs WHERE store_key='asset_catalog'`).Scan(&payload)
		if err == nil && !snapshotNeverWritten(payload) {
			t.Fatalf("%s: a snapshot was written over the lost one: %q", state, payload)
		}
	}

	// The write that does not know the number is refused the same way.
	db := stateBlobTableForTest(t, false)
	for _, statement := range []string{
		`DROP TABLE IF EXISTS cp_state_rows`,
		`CREATE TABLE IF NOT EXISTS cp_state_rows (store_key text NOT NULL, kind text NOT NULL, tenant_id text NOT NULL, id text NOT NULL, record jsonb NOT NULL DEFAULT 'null', version bigint NOT NULL, deleted boolean NOT NULL DEFAULT false, PRIMARY KEY (store_key, kind, tenant_id, id))`,
		`INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version) VALUES ('asset_catalog','alias','tenant_one','db','"ep-1"',5)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = db.Exec(`DROP TABLE IF EXISTS cp_state_rows`) })
	p := postgresBlobPersister{db: db, key: "asset_catalog"}
	if err := p.UpdateContext(ctx, func(raw []byte) ([]byte, error) { return []byte(`{"written":"over"}`), nil }); !errors.Is(err, assetcatalog.ErrSnapshotUnreadable) {
		t.Fatalf("a write that does not know the number went over a lost snapshot: %v", err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_blobs WHERE store_key='asset_catalog'`); got != 0 {
		t.Fatal("the write that was refused left a row behind")
	}
}

// Decided 2026-11-18: in a real database, a catalog never written is kept as rows from its first write, and a
// control plane that starts afterwards finds it so.
func TestANewCatalogIsKeptAsRowsInTheDatabase(t *testing.T) {
	db := stateRowTablesForTest(t)
	open := func() *assetcatalog.Store {
		s := assetcatalog.NewStore()
		s.KeepNewCatalogsAsRows()
		if err := s.SetPersister(postgresBlobPersister{db: db, key: "asset_catalog"}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	first, standby := open(), open()
	destinationOn(t, first, "db", "10.0.0.1")
	if got := first.KeptAs(); got != "rows" {
		t.Fatalf("after its first write the catalog is kept as %q", got)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='asset_catalog' AND kind='endpoint'`); got != 1 {
		t.Fatalf("%d destinations are held as rows, want 1", got)
	}
	// The control plane that was already open, and one that starts now.
	destinationOn(t, standby, "web", "10.0.0.2")
	for _, s := range []*assetcatalog.Store{first, standby, open()} {
		if err := s.RefreshShared(); err != nil {
			t.Fatal(err)
		}
		if got := destinationNames(s); len(got) != 2 || s.KeptAs() != "rows" {
			t.Fatalf("a control plane holds %v, kept as %q", got, s.KeptAs())
		}
	}
	// A release that only reads the snapshot does not start on it, as documented.
	if err := assetcatalog.NewStore().SetPersister(snapshotOnlyForTest{postgresBlobPersister{db: db, key: "asset_catalog"}}); !errors.Is(err, assetcatalog.ErrPersistence) {
		t.Fatalf("a release that only reads the snapshot started on a catalog kept as rows: %v", err)
	}
}
