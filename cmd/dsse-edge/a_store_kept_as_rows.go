package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lib/pq"
)

// a_store_kept_as_rows.go — the database half of keeping a store as one row for each record
// (assetcatalog/one_record_is_one_row.go says why, and what the two ways of keeping it owe each other).
//
// Three rows carry the locks. A writer of the snapshot holds the snapshot's row in cp_state_blobs; a writer
// of rows holds the store's row in cp_state_row_stores; a move holds both, the snapshot's first. Each reads
// which way is in force from the row it holds, so no write lands in the form that is not the store.

// How many versions back a removed record is remembered, and how often what is older is cleared away. A
// reader further behind than this reads every record instead.
var (
	stateRowsRemovalsRemembered int64 = 10000
	stateRowsClearedEvery       int64 = 1000
)

// stateMoveLimit is how long a move of a whole store between its two forms may take before it is given up and
// rolled back.
//
// ★ IT IS LESS THAN WHAT THE LEADER'S SESSION ALLOWS ONE STATEMENT (third review of 2026-11-18). The first
// value was ten minutes, and the session ends any single statement or commit at its own ceiling by ending the
// connection — which is the connection that holds leadership. A move whose one large statement outran the
// ceiling would have cost the control plane its lead with most of its time unspent. Kept inside the ceiling,
// the database ends the statement first, the move rolls back, and the session lives.
func stateMoveLimit() time.Duration {
	limit := leaderSessionStatementCeiling - 2*cpStatementCancelGrace
	if limit < cpStateBlobDBTimeout {
		limit = cpStateBlobDBTimeout
	}
	return limit
}

// What takes the snapshot's place when the store is moved to rows (assetcatalog knows the same text).
var stateSnapshotMovedToRows = string(blobstore.KeptAsRowsMarker)

type stateRowQuerier interface {
	queryRow(query string, args ...any) cpSQLRow
	query(query string, args ...any) (*sql.Rows, error)
}

type stateRowsInTx struct {
	budget *cpStatementBudget
	tx     *sql.Tx
}

func (q stateRowsInTx) queryRow(query string, args ...any) cpSQLRow {
	return q.budget.queryRow(q.tx, query, args...)
}
func (q stateRowsInTx) query(query string, args ...any) (*sql.Rows, error) {
	return q.budget.query(q.tx, query, args...)
}

type stateRowsReadOnly struct {
	ctx context.Context
	tx  *sql.Tx
}

func (q stateRowsReadOnly) queryRow(query string, args ...any) cpSQLRow {
	return q.tx.QueryRowContext(q.ctx, query, args...)
}
func (q stateRowsReadOnly) query(query string, args ...any) (*sql.Rows, error) {
	return q.tx.QueryContext(q.ctx, query, args...)
}

// readStateRows returns what changed after since — or every record, when since is zero, older than the
// removals still remembered, or newer than the store's version.
//
// ★ A READER AHEAD OF THE DATABASE HOLDS WHAT THE DATABASE NO LONGER HAS (review of 2026-11-19). The database was
// restored to an earlier, consistent moment while a control plane ran: it held version 4, the store said 3, and
// "what changed after 4" is nothing. That control plane went on admitting a device that one opened afterwards
// refused. A version the store has not reached is answered with every record.
func readStateRows(q stateRowQuerier, key string, since, floor, current int64) ([]blobstore.RowChange, bool, error) {
	whole := since == 0 || since < floor || since > current
	var rows *sql.Rows
	var err error
	if whole {
		rows, err = q.query(`SELECT kind, tenant_id, id, record::text, deleted FROM cp_state_rows WHERE store_key=$1 AND NOT deleted`, key)
	} else {
		rows, err = q.query(`SELECT kind, tenant_id, id, record::text, deleted FROM cp_state_rows WHERE store_key=$1 AND version > $2`, key, since)
	}
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []blobstore.RowChange
	for rows.Next() {
		var r blobstore.RowChange
		var record string
		if err := rows.Scan(&r.Kind, &r.TenantID, &r.ID, &record, &r.Deleted); err != nil {
			return nil, false, err
		}
		if !r.Deleted {
			r.Record = json.RawMessage(record)
		}
		out = append(out, r)
	}
	return out, whole, rows.Err()
}

// writeStateRows stores the changes under version. erased is true when an organization was erased: its rows
// are gone, the notes of removal with them, and the caller makes every reader read every record again.
func writeStateRows(budget *cpStatementBudget, tx *sql.Tx, key string, all []blobstore.RowChange, version int64) (erased bool, err error) {
	changes := make([]blobstore.RowChange, 0, len(all))
	var organizations []string
	for _, c := range all {
		if c.Erase {
			organizations = append(organizations, c.TenantID)
			continue
		}
		changes = append(changes, c)
	}
	if len(changes) > 0 {
		if err := upsertStateRows(budget, tx, key, changes, version); err != nil {
			return false, err
		}
	}
	// After the changes of the same write, so that nothing they stored for the organization remains either.
	if len(organizations) > 0 {
		result, err := budget.exec(tx, `DELETE FROM cp_state_rows WHERE store_key=$1 AND tenant_id = ANY($2::text[])`, key, pq.Array(organizations))
		if err != nil {
			return false, err
		}
		// Only an erasure that removed rows moves the start of the history. One that found nothing — a retry, or
		// an organization that never had a row — made every other control plane read every record again
		// (re-review of 2026-11-19).
		removed, err := result.RowsAffected()
		if err != nil {
			return false, err
		}
		return removed > 0, nil
	}
	return false, nil
}

func upsertStateRows(budget *cpStatementBudget, tx *sql.Tx, key string, changes []blobstore.RowChange, version int64) error {
	kinds, tenants, ids, records := make([]string, len(changes)), make([]string, len(changes)), make([]string, len(changes)), make([]string, len(changes))
	deleted := make([]bool, len(changes))
	for i, c := range changes {
		kinds[i], tenants[i], ids[i], deleted[i] = c.Kind, c.TenantID, c.ID, c.Deleted
		records[i] = "null"
		if !c.Deleted {
			if !json.Valid(c.Record) {
				return fmt.Errorf("a %s to store is not a record", c.Kind)
			}
			records[i] = string(c.Record)
		}
	}
	_, err := budget.exec(tx, `INSERT INTO cp_state_rows (store_key, kind, tenant_id, id, record, version, deleted)
		SELECT $1, k, t, i, r::jsonb, $2, d FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::boolean[]) AS u(k, t, i, r, d)
		ON CONFLICT (store_key, kind, tenant_id, id) DO UPDATE SET record = EXCLUDED.record, version = EXCLUDED.version, deleted = EXCLUDED.deleted`,
		key, version, pq.Array(kinds), pq.Array(tenants), pq.Array(ids), pq.Array(records), pq.Array(deleted))
	return err
}

// RowsVersion says whether rows are the store, and their version.
func (p postgresBlobPersister) RowsVersion(parent context.Context) (bool, int64, error) {
	ctx, cancel := context.WithTimeout(parent, cpStateBlobDBTimeout)
	defer cancel()
	var authority string
	var version int64
	err := p.db.QueryRowContext(ctx, `SELECT authority, version FROM cp_state_row_stores WHERE store_key=$1`, p.key).Scan(&authority, &version)
	if err == sql.ErrNoRows {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	return authority == "rows", version, nil
}

// ReadRows reads, at one moment of the database, what changed after since and the version that brings a
// reader to.
func (p postgresBlobPersister) ReadRows(parent context.Context, since int64) ([]blobstore.RowChange, []byte, int64, bool, error) {
	ctx, cancel := context.WithTimeout(parent, 4*cpStateBlobDBTimeout)
	defer cancel()
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, nil, 0, false, err
	}
	defer tx.Rollback()
	q := stateRowsReadOnly{ctx, tx}
	var authority, meta string
	var version, floor int64
	err = q.queryRow(`SELECT authority, version, floor, meta FROM cp_state_row_stores WHERE store_key=$1`, p.key).Scan(&authority, &version, &floor, &meta)
	if err == sql.ErrNoRows || (err == nil && authority != "rows") {
		return nil, nil, 0, false, blobstore.ErrNotKeptAsRows
	}
	if err != nil {
		return nil, nil, 0, false, err
	}
	changes, whole, err := readStateRows(q, p.key, since, floor, version)
	if err != nil {
		return nil, nil, 0, false, err
	}
	return changes, []byte(meta), version, whole, nil
}

// UpdateRows makes one change in a store kept as rows: the store's row is locked, edit is told the stored
// version and reads through the same transaction, and what it returns is stored under the next version.
func (p postgresBlobPersister) UpdateRows(parent context.Context, edit func(version int64, read func(since int64) ([]blobstore.RowChange, []byte, bool, error)) ([]blobstore.RowChange, []byte, error)) (version int64, err error) {
	commitAttempted := false
	defer func() {
		if err != nil && !commitAttempted && !errors.Is(err, blobstore.ErrNotKeptAsRows) {
			err = writeNotCommittedError{err}
		}
	}()
	ctx, cancel := context.WithTimeout(parent, cpStateBlobDBTimeout)
	defer cancel()
	budget := newCPStatementBudget(ctx)
	defer budget.cancel()
	tx, finish, err := beginCPWriteTransactionContexts(ctx, budget.sqlCtx, p.db, nil)
	if err != nil {
		return 0, err
	}
	defer finish()
	defer tx.Rollback()
	if err := guardClickhouseRetentionPolicy(budget, tx, p.key); err != nil {
		return 0, err
	}
	var authority, meta string
	var floor int64
	err = budget.queryRow(tx, `SELECT authority, version, floor, meta FROM cp_state_row_stores WHERE store_key=$1 FOR UPDATE`, p.key).Scan(&authority, &version, &floor, &meta)
	if err == sql.ErrNoRows || (err == nil && authority != "rows") {
		return 0, blobstore.ErrNotKeptAsRows
	}
	if err != nil {
		return 0, err
	}
	if err := cpWriteContextError(parent, ctx); err != nil {
		return 0, err
	}
	q := stateRowsInTx{budget, tx}
	changes, newMeta, err := edit(version, func(since int64) ([]blobstore.RowChange, []byte, bool, error) {
		rows, whole, err := readStateRows(q, p.key, since, floor, version)
		return rows, []byte(meta), whole, err
	})
	if err != nil {
		return 0, err
	}
	if len(changes) > 0 || string(newMeta) != meta {
		version++
		erased, err := writeStateRows(budget, tx, p.key, changes, version)
		if err != nil {
			return 0, err
		}
		if erased {
			floor = version
		}
		if version%stateRowsClearedEvery == 0 && version-stateRowsRemovalsRemembered > floor {
			floor = version - stateRowsRemovalsRemembered
			if _, err := budget.exec(tx, `DELETE FROM cp_state_rows WHERE store_key=$1 AND deleted AND version <= $2`, p.key, floor); err != nil {
				return 0, err
			}
		}
		if _, err := budget.exec(tx, `UPDATE cp_state_row_stores SET version=$2, floor=$3, meta=$4 WHERE store_key=$1`, p.key, version, floor, string(newMeta)); err != nil {
			return 0, err
		}
	}
	// As in UpdateContext: a cancellation seen here is a definite rollback; one racing after it is not
	// reclassified, because a driver may report it after the commit landed.
	if err := cpWriteContextError(parent, ctx); err != nil {
		return 0, err
	}
	commitAttempted = true
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return version, nil
}

// lockSnapshotAndRows takes the two rows a move holds, the snapshot's first, creating either when it is not
// there. It returns the snapshot (nil when it was never written), which way is in force, and the version.
//
// ★ THE ROW MADE TO HOLD THE LOCK IS NOT A CATALOG. A snapshot never written has no row to lock, so one is
// made, and what it holds is an empty object — which no control plane reads as a catalog. A move that turns
// out to have nothing to do must not commit that: unwritten is true when the row was made here, and the caller
// that stores nothing removes it again (leaveSnapshotUnwritten).
func (p postgresBlobPersister) lockSnapshotAndRows(budget *cpStatementBudget, tx *sql.Tx) (snapshot []byte, authority string, version int64, unwritten bool, err error) {
	inserted, err := budget.exec(tx, `INSERT INTO cp_state_blobs (store_key,payload,updated_at) VALUES ($1,'{}',now()) ON CONFLICT (store_key) DO NOTHING`, p.key)
	if err != nil {
		return nil, "", 0, false, err
	}
	if err := budget.queryRow(tx, `SELECT payload FROM cp_state_blobs WHERE store_key=$1 FOR UPDATE`, p.key).Scan(&snapshot); err != nil {
		return nil, "", 0, false, err
	}
	if n, err := inserted.RowsAffected(); err != nil {
		return nil, "", 0, false, err
	} else if n == 1 || snapshotNeverWritten(snapshot) {
		// ★ AND ONE LEFT BY AN EARLIER BUILD IS THE SAME THING (second review of 2026-11-18). A build of this
		// release committed that empty object when a move had nothing to do. No write of a store stores it —
		// each writes its whole snapshot — so a row holding exactly that is a catalog never written, and is
		// treated as one: removed when this move stores nothing, replaced when it stores something.
		snapshot, unwritten = nil, true
	}
	if _, err := budget.exec(tx, `INSERT INTO cp_state_row_stores (store_key) VALUES ($1) ON CONFLICT (store_key) DO NOTHING`, p.key); err != nil {
		return nil, "", 0, false, err
	}
	if err := budget.queryRow(tx, `SELECT authority, version FROM cp_state_row_stores WHERE store_key=$1 FOR UPDATE`, p.key).Scan(&authority, &version); err != nil {
		return nil, "", 0, false, err
	}
	return snapshot, authority, version, unwritten, nil
}

// noRecordsBesideAnUnwrittenSnapshot refuses when the snapshot is absent, or the empty object, and the rows
// hold records.
//
// ★ "NEVER WRITTEN" IS A CLAIM ABOUT THE WHOLE STORE, AND THE ROWS CAN CONTRADICT IT (fourth review of
// 2026-11-18). A snapshot that is missing or empty was taken for a catalog never written, and the rows beside
// it removed as left-overs — when the snapshot had been lost or emptied and those rows were the only copy of
// two organizations' records. A store with records in its rows was written. The contradiction is settled by
// a person, with both still there; a control plane's memory of what it once held is not asked, because it is
// gone at the next restart.
func (p postgresBlobPersister) noRecordsBesideAnUnwrittenSnapshot(budget *cpStatementBudget, tx *sql.Tx) error {
	return refuseAWriteOverRecordsKeptAsRows(budget, tx, p.key)
}

// snapshotNeverWritten is the one reading of "this snapshot was never written" for the database half, and it is
// the reading the catalog itself makes (assetcatalog neverWritten): absent, or an empty object with or without
// space around it. The two halves once read it differently — one by exact bytes — and a snapshot the catalog
// took for empty was one the database took for a catalog, so rows were removed beside it (fifth review of
// 2026-11-18).
func snapshotNeverWritten(snapshot []byte) bool {
	return snapshot == nil || string(bytes.TrimSpace(snapshot)) == "{}"
}

// stateRowRecords counts the records a store holds as rows, in a transaction or outside one; zero where the
// tables are not there.
func stateRowRecords(queryRow func(query string, args ...any) cpSQLRow, key string) (int, error) {
	var tables bool
	if err := queryRow(`SELECT to_regclass('cp_state_rows') IS NOT NULL`).Scan(&tables); err != nil || !tables {
		return 0, err
	}
	var records int
	err := queryRow(`SELECT count(*) FROM cp_state_rows WHERE store_key=$1 AND NOT deleted`, key).Scan(&records)
	return records, err
}

// refuseAWriteOverRecordsKeptAsRows is asked by every write of a snapshot that finds it never written.
//
// ★★★ AN ORDINARY WRITE DID WHAT THE MOVE HAD BEEN STOPPED FROM DOING (fifth review of 2026-11-18). With the
// snapshot lost and two organizations' records still in the rows, being told to keep the store as a snapshot
// was refused and the rows kept. Then a control plane restarted, opened the store as empty without a word,
// and the first destination an administrator added became the whole catalog — after which the same request
// found a readable snapshot and removed the rows. The contradiction is the same whichever write meets it,
// and it is refused in the transaction of every one of them, so no order of restarts and requests gets past.
func refuseAWriteOverRecordsKeptAsRows(budget *cpStatementBudget, tx *sql.Tx, key string) error {
	// Only a store that can be kept as rows has rows to contradict it. Every other store's first write would
	// otherwise ask two questions of the database to learn nothing.
	if !stateStoresThatCanBeKeptAsRows[key] {
		return nil
	}
	records, err := stateRowRecords(func(query string, args ...any) cpSQLRow { return budget.queryRow(tx, query, args...) }, key)
	if err != nil {
		return err
	}
	if records > 0 {
		log.Printf("state store %q: its snapshot is missing or empty and %d records are held as rows beside it — nothing is written over "+
			"either. The two are settled by a person: restore the snapshot, or make the rows the store", key, records)
		return fmt.Errorf("%w: it is missing or empty, and %d records are held as rows beside it", blobstore.ErrSnapshotUnreadable, records)
	}
	return nil
}

// stateStoresThatCanBeKeptAsRows names the stores that have a row form. A test may add its own key.
var stateStoresThatCanBeKeptAsRows = map[string]bool{"asset_catalog": true, "policy_rules": true, "enrolled_inventory": true}

// RecordsKeptAsRows is how many records the store holds as rows, for a control plane that finds the snapshot
// never written and must not take that for an empty store.
func (p postgresBlobPersister) RecordsKeptAsRows(parent context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(parent, cpStateBlobDBTimeout)
	defer cancel()
	return stateRowRecords(func(query string, args ...any) cpSQLRow { return p.db.QueryRowContext(ctx, query, args...) }, p.key)
}

// leaveSnapshotUnwritten removes the row lockSnapshotAndRows made to hold the lock.
func (p postgresBlobPersister) leaveSnapshotUnwritten(budget *cpStatementBudget, tx *sql.Tx) error {
	_, err := budget.exec(tx, `DELETE FROM cp_state_blobs WHERE store_key=$1`, p.key)
	return err
}

func (p postgresBlobPersister) move(parent context.Context, body func(budget *cpStatementBudget, tx *sql.Tx) error) (err error) {
	commitAttempted := false
	defer func() {
		if err != nil && !commitAttempted {
			err = writeNotCommittedError{err}
		}
	}()
	// ★ A MOVE IS NOT ONE RECORD'S WORTH OF WORK (measured 2026-11-18, three regions: 102,000 destinations,
	// 204,000 rows). Given the five seconds every other write of a store has, the move of a catalog that size
	// was ended by its own limit — cleanly, the catalog stayed a snapshot — and so the catalogs that most
	// need rows were the ones that could not be moved to them. It is one transaction either way and holds the
	// leader's writes for as long as it runs, which the operator is told.
	ctx, cancel := context.WithTimeout(parent, stateMoveLimit())
	defer cancel()
	budget := newCPStatementBudgetWithin(ctx, stateMoveLimit())
	defer budget.cancel()
	tx, finish, err := beginCPWriteTransactionContexts(ctx, budget.sqlCtx, p.db, nil)
	if err != nil {
		return err
	}
	defer finish()
	defer tx.Rollback()
	if err := guardClickhouseRetentionPolicy(budget, tx, p.key); err != nil {
		return err
	}
	if err := body(budget, tx); err != nil {
		return err
	}
	if err := cpWriteContextError(parent, ctx); err != nil {
		return err
	}
	commitAttempted = true
	return tx.Commit()
}

// MoveToRows makes rows the store, from its snapshot, in one transaction. A store already kept as rows is
// left as it is.
func (p postgresBlobPersister) MoveToRows(parent context.Context, convert func(snapshot []byte) ([]blobstore.RowChange, []byte, error)) error {
	return p.move(parent, func(budget *cpStatementBudget, tx *sql.Tx) error {
		snapshot, authority, version, unwritten, err := p.lockSnapshotAndRows(budget, tx)
		if err != nil {
			return err
		}
		if authority == "rows" {
			if unwritten {
				// Rows are the store and nothing stands in the snapshot's place: put the marker there.
				_, err := budget.exec(tx, `UPDATE cp_state_blobs SET payload=$2,updated_at=now() WHERE store_key=$1`, p.key, []byte(stateSnapshotMovedToRows))
				return err
			}
			return nil
		}
		if string(snapshot) == stateSnapshotMovedToRows {
			return fmt.Errorf("the snapshot of %q says it was moved to rows and the store says it was not", p.key)
		}
		if unwritten {
			// The move replaces the rows with what the snapshot holds, and a snapshot never written holds
			// nothing: rows with records in them would be replaced by none.
			if err := p.noRecordsBesideAnUnwrittenSnapshot(budget, tx); err != nil {
				return err
			}
		}
		rows, meta, err := convert(snapshot)
		if err != nil {
			return err
		}
		version++
		if _, err := budget.exec(tx, `DELETE FROM cp_state_rows WHERE store_key=$1`, p.key); err != nil {
			return err
		}
		if _, err := writeStateRows(budget, tx, p.key, rows, version); err != nil {
			return err
		}
		// Every reader holding an earlier version reads every record: the rows were replaced, not changed.
		if _, err := budget.exec(tx, `UPDATE cp_state_row_stores SET authority='rows', version=$2, floor=$2, meta=$3 WHERE store_key=$1`, p.key, version, string(meta)); err != nil {
			return err
		}
		_, err = budget.exec(tx, `UPDATE cp_state_blobs SET payload=$2,updated_at=now() WHERE store_key=$1`, p.key, []byte(stateSnapshotMovedToRows))
		return err
	})
}

// MoveToSnapshot makes the snapshot the store again, written from its rows, in one transaction. A store
// already kept as a snapshot is left as it is.
func (p postgresBlobPersister) MoveToSnapshot(parent context.Context, convert func(rows []blobstore.RowChange, meta []byte) ([]byte, error), usable func(snapshot []byte) error) error {
	return p.move(parent, func(budget *cpStatementBudget, tx *sql.Tx) error {
		snapshot, authority, version, unwritten, err := p.lockSnapshotAndRows(budget, tx)
		if err != nil {
			return err
		}
		if authority != "rows" {
			// ★ AND ONLY BESIDE A SNAPSHOT THAT IS A CATALOG (third review of 2026-11-18). The rows of a store
			// kept as a snapshot are removed because the snapshot holds everything. One that cannot be read
			// holds nothing anyone can use, and the rows beside it may be the only readable copy there is: they
			// stay, and the administrator is told the snapshot is what is wrong.
			if !unwritten && usable != nil {
				if err := usable(snapshot); err != nil {
					return fmt.Errorf("%w: %v", blobstore.ErrSnapshotUnreadable, err)
				}
			}
			if unwritten {
				if err := p.noRecordsBesideAnUnwrittenSnapshot(budget, tx); err != nil {
					return err
				}
			}
			// ★ ROWS OF A STORE KEPT AS A SNAPSHOT ARE NOBODY'S (second review of 2026-11-18). An earlier
			// build went back to the snapshot and left the rows; with the snapshot in force this request
			// had nothing to do and returned, so they stayed, and an organization erased afterwards stayed in
			// them. Told to keep the store as a snapshot, this makes that true of the whole database.
			if _, err := budget.exec(tx, `DELETE FROM cp_state_rows WHERE store_key=$1`, p.key); err != nil {
				return err
			}
			if unwritten {
				return p.leaveSnapshotUnwritten(budget, tx)
			}
			return nil
		}
		var meta string
		if err := budget.queryRow(tx, `SELECT meta FROM cp_state_row_stores WHERE store_key=$1`, p.key).Scan(&meta); err != nil {
			return err
		}
		rows, _, err := readStateRows(stateRowsInTx{budget, tx}, p.key, 0, 0, 0)
		if err != nil {
			return err
		}
		written, err := convert(rows, []byte(meta))
		if err != nil {
			return err
		}
		if _, err := budget.exec(tx, `UPDATE cp_state_blobs SET payload=$2,updated_at=now() WHERE store_key=$1`, p.key, written); err != nil {
			return err
		}
		// ★ THE ROWS GO WITH THE MOVE. A release that only reads the snapshot does not know these tables: left
		// here, the rows would keep a copy of every organization's records that such a release can neither
		// see nor erase — an organization erased after going back would stay in the database.
		if _, err := budget.exec(tx, `DELETE FROM cp_state_rows WHERE store_key=$1`, p.key); err != nil {
			return err
		}
		_, err = budget.exec(tx, `UPDATE cp_state_row_stores SET authority='snapshot', version=$2, floor=$2 WHERE store_key=$1`, p.key, version+1)
		return err
	})
}

var _ blobstore.RowStore = postgresBlobPersister{}
