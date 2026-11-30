package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// Decided 2026-11-19 (plan A): a control plane of the release before reads, on a real PostgreSQL in both forms,
// a ledger a later release wrote — a later version, and fields it does not know — and changes nothing in it.
// A control plane that read the ledger before the later release wrote it finds that out when it writes.
func TestALedgerALaterReleaseWroteIsReadAndNotWrittenOnPostgres(t *testing.T) {
	for _, form := range []string{"snapshot", "rows"} {
		t.Run(form, func(t *testing.T) {
			db := stateRowTablesForTest(t)
			ctx := context.Background()
			const now = "2026-11-19T01:00:00Z"
			open := func() *enrolledinventory.Ledger {
				l := enrolledinventory.NewLedger()
				if form == "rows" {
					l.KeepNewLedgersAsRows()
				}
				if err := l.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
					t.Fatalf("a ledger a later release wrote was not read: %v", err)
				}
				return l
			}
			a := open()
			for _, id := range []string{"laptop", "phone"} {
				if _, err := a.EnrollGroupForTenantContext(ctx, id, "org", "org", "", "", now, false); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := a.SetEnabledContext(ctx, "phone", "org", false, now); err != nil {
				t.Fatal(err)
			}
			writeAsALaterRelease(t, db, form)
			before := ledgerInTheDatabase(t, db)

			b := open()
			if !b.IsAdmitted("laptop") || b.IsAdmitted("phone") {
				t.Fatalf("a ledger a later release wrote was read as %+v", b.List())
			}
			writes := map[string]func(l *enrolledinventory.Ledger) error{
				"register": func(l *enrolledinventory.Ledger) error {
					_, err := l.EnrollGroupForTenantContext(ctx, "new", "org", "org", "", "", now, false)
					return err
				},
				"enable": func(l *enrolledinventory.Ledger) error {
					_, err := l.SetEnabledContext(ctx, "phone", "org", true, now)
					return err
				},
				"group": func(l *enrolledinventory.Ledger) error {
					_, _, err := l.SetGroupContext(ctx, "laptop", "org", "ring-2", now)
					return err
				},
				"remove": func(l *enrolledinventory.Ledger) error {
					_, err := l.RemoveCheckedContext(ctx, "laptop", "org", now)
					return err
				},
				"retire": func(l *enrolledinventory.Ledger) error { _, err := l.RetireTenantContext(ctx, "org", now); return err },
				"erase":  func(l *enrolledinventory.Ledger) error { _, err := l.RemoveTenantContext(ctx, "org"); return err },
			}
			for what, write := range writes {
				for who, l := range map[string]*enrolledinventory.Ledger{"opened after": b, "opened before": a} {
					if err := write(l); !errors.Is(err, enrolledinventory.ErrWrittenByALaterRelease) {
						t.Fatalf("%s, by a control plane %s a later release wrote: %v", what, who, err)
					}
				}
			}
			if ledgerInTheDatabase(t, db) != before {
				t.Fatal("a control plane of the release before changed what a later release wrote")
			}
		})
	}
}

// writeAsALaterRelease rewrites the ledger as a later release would: its version, and a field this release does
// not know in every device.
func writeAsALaterRelease(t *testing.T, db *sql.DB, form string) {
	t.Helper()
	if form == "rows" {
		for _, q := range []string{
			`UPDATE cp_state_row_stores SET meta='{"schema_version":"enrolled_inventory_state.v3"}', version=version+1 WHERE store_key='enrolled_inventory'`,
			`UPDATE cp_state_rows SET record = record || '{"colour":"blue"}'::jsonb,
				version=(SELECT version FROM cp_state_row_stores WHERE store_key='enrolled_inventory')
				WHERE store_key='enrolled_inventory' AND kind='entry' AND NOT deleted`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	var payload []byte
	if err := db.QueryRow(`SELECT payload FROM cp_state_blobs WHERE store_key='enrolled_inventory'`).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	var entries map[string]map[string]any
	if err := json.Unmarshal(payload, &top); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(top["entries"], &entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		e["colour"] = "blue"
	}
	top["entries"], _ = json.Marshal(entries)
	top["schema_version"] = json.RawMessage(`"enrolled_inventory_state.v3"`)
	top["audit"] = json.RawMessage(`{"kept":true}`)
	later, _ := json.Marshal(top)
	if _, err := db.Exec(`UPDATE cp_state_blobs SET payload=$1 WHERE store_key='enrolled_inventory'`, later); err != nil {
		t.Fatal(err)
	}
}

// ledgerInTheDatabase is everything the database holds of the ledger.
func ledgerInTheDatabase(t *testing.T, db *sql.DB) string {
	t.Helper()
	var payload, meta, rows sql.NullString
	var version sql.NullInt64
	_ = db.QueryRow(`SELECT payload::text FROM cp_state_blobs WHERE store_key='enrolled_inventory'`).Scan(&payload)
	_ = db.QueryRow(`SELECT meta, version FROM cp_state_row_stores WHERE store_key='enrolled_inventory'`).Scan(&meta, &version)
	if err := db.QueryRow(`SELECT string_agg(kind||'/'||tenant_id||'/'||id||'='||record::text||'/'||deleted::text||'/'||version::text, '|' ORDER BY kind, tenant_id, id)
		FROM cp_state_rows WHERE store_key='enrolled_inventory'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%v|%v|%v|%v", payload, meta, version, rows)
}

// The ledger's file a later release wrote is not carried into a shared database by a control plane of the release
// before; the list a start seeds from reads it.
func TestALaterReleasesLedgerFileIsNotCarriedIntoTheDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled_inventory.json")
	l := enrolledinventory.NewLedger()
	if err := l.SetPersisterChecked(blobstore.NewSnapshotAndChangesFile(path)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.EnrollGroupForTenant("laptop", "org", "org", "", "", "2026-11-19T01:00:00Z", false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	whole, err := enrolledinventory.SnapshotOfFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(whole, &top); err != nil {
		t.Fatal(err)
	}
	top["schema_version"] = json.RawMessage(`"enrolled_inventory_state.v3"`)
	top["audit"] = json.RawMessage(`{"kept":true}`)
	later, _ := json.Marshal(top)
	store := blobstore.NewSnapshotAndChangesFile(path)
	if _, _, err := store.LoadWithChanges(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(later); err != nil {
		t.Fatal(err)
	}
	if _, err := readCPStateImportSource(path, "enrolled_inventory"); !errors.Is(err, enrolledinventory.ErrWrittenByALaterRelease) {
		t.Fatalf("a later release's ledger file was carried into the database: %v", err)
	}
	set, err := loadEnrolledInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set["laptop"]; !ok {
		t.Fatal("the list a start seeds from does not read a later release's ledger")
	}
}
