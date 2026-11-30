package main

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// In a real database: a ledger never written is kept as rows from the first enrolment, one enrolment stores one
// row, every control plane holds the same devices, and the population a PKI transaction reads is the rows.
func TestOneDeviceIsOneRowInTheDatabase(t *testing.T) {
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
	enrol := func(l *enrolledinventory.Ledger, id, tenant string) {
		t.Helper()
		if _, err := l.EnrollGroupForTenantContext(ctx, id, tenant, tenant, "", "", now, false); err != nil {
			t.Fatalf("enrol %s: %v", id, err)
		}
	}
	leader, standby := open(), open()
	for i := 0; i < 60; i++ {
		enrol(leader, fmt.Sprintf("device-%02d", i), "tenant_x")
	}
	if leader.KeptAs() != "rows" {
		t.Fatalf("after its first write the ledger is kept as %q", leader.KeptAs())
	}
	version := func() int {
		return countOf(t, db, `SELECT version FROM cp_state_row_stores WHERE store_key='enrolled_inventory'`)
	}
	before := version()
	enrol(standby, "from-standby", "tenant_y")
	if after := version(); after != before+1 {
		t.Fatalf("the version went from %d to %d for one enrolment", before, after)
	} else if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='enrolled_inventory' AND version=$1`, after); got != 1 {
		t.Fatalf("one enrolment wrote %d rows", got)
	}
	if _, err := standby.SetEnabledContext(ctx, "device-00", "tenant_x", false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := leader.RemoveCheckedContext(ctx, "device-01", "tenant_x", now); err != nil {
		t.Fatal(err)
	}
	for _, l := range []*enrolledinventory.Ledger{leader, standby, open()} {
		if _, err := l.ReloadFromStore(); err != nil {
			t.Fatal(err)
		}
		if got := len(l.List()); got != 60 || l.IsAdmitted("device-00") || l.IsAdmitted("device-01") || !l.IsAdmitted("device-02") || l.KeptAs() != "rows" {
			t.Fatalf("a control plane holds %d devices (00 admitted %v, 01 admitted %v), kept as %q", got, l.IsAdmitted("device-00"), l.IsAdmitted("device-01"), l.KeptAs())
		}
	}
	// The population read for PKI: by the ledger, and inside a transaction as the trust distribution reads it.
	population, err := leader.ListForPKI()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		t.Fatal(err)
	}
	inTx, err := pkiPopulationFromRows(ctx, tx)
	_ = tx.Rollback()
	if err != nil || len(inTx) != len(population) || len(population) != 60 {
		t.Fatalf("the population is %d by the ledger and %d inside a transaction (%v); want 60, the removed device left out", len(population), len(inTx), err)
	}
	// Erasing an organization leaves no row of it.
	if _, err := leader.RemoveTenantContext(ctx, "tenant_x"); err != nil {
		t.Fatal(err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='enrolled_inventory' AND tenant_id='tenant_x'`); got != 0 {
		t.Fatalf("%d rows of the erased organization remain", got)
	}
	if _, err := standby.ReloadFromStore(); err != nil || standby.CountTenantRecords("tenant_x") != 0 || standby.CountTenantRecords("tenant_y") != 1 {
		t.Fatalf("after the erasure the standby holds %d and %d (%v)", standby.CountTenantRecords("tenant_x"), standby.CountTenantRecords("tenant_y"), err)
	}
	// The snapshot is lost while the rows hold devices: no control plane starts on it as an empty fleet, and
	// nothing saves a snapshot over it.
	if _, err := db.Exec(`DELETE FROM cp_state_blobs WHERE store_key='enrolled_inventory'`); err != nil {
		t.Fatal(err)
	}
	if err := enrolledinventory.NewLedger().SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err == nil {
		t.Fatal("a control plane started on a missing snapshot beside devices held as rows")
	}
	if err := (postgresBlobPersister{db: db, key: "enrolled_inventory"}).Save([]byte(`{"schema_version":"enrolled_inventory_state.v2","entries":{}}`)); err == nil {
		t.Fatal("a snapshot was saved whole over a store whose rows hold devices")
	}
}
