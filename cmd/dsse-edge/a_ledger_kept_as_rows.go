package main

import (
	"context"
	"database/sql"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// pkiPopulationFromRows reads, inside a PKI transaction, the enrolled devices of a ledger kept as one row for
// each device. The store's row is locked for sharing until the transaction ends: a write to the ledger takes
// that row for update, so none lands between this reading and the commit — what the lock on the snapshot's row
// gave when the ledger was one snapshot.
func pkiPopulationFromRows(ctx context.Context, tx *sql.Tx) ([]enrolledinventory.Entry, error) {
	q := stateRowsReadOnly{ctx, tx}
	var authority, meta string
	var floor int64
	if err := q.queryRow(`SELECT authority, floor, meta FROM cp_state_row_stores WHERE store_key=$1 FOR SHARE`, "enrolled_inventory").Scan(&authority, &floor, &meta); err != nil {
		return nil, err
	}
	if authority != "rows" {
		return nil, enrolledinventory.ErrInventoryLoad
	}
	rows, _, err := readStateRows(q, "enrolled_inventory", 0, floor, 0)
	if err != nil {
		return nil, err
	}
	return enrolledinventory.DecodePKIPopulationRows(rows, []byte(meta))
}
