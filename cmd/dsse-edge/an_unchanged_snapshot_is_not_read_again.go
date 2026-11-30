package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lib/pq"
)

// an_unchanged_snapshot_is_not_read_again.go — a store kept as one snapshot can ask which write the snapshot is
// from, and leave it where it is when that has not changed.
//
// ★★★ EVERY READ TRANSFERRED EVERYTHING (measured 2026-11-17 on three regions, and 2026-11-18). A store kept
// as one row of cp_state_blobs was read whole to learn whether it had changed: by every control plane that
// does not lead, each time it listed the store or was asked which configuration is current, and by the one
// that leads, before each write, to change one record in it. With 17,000 destinations that is 2.6 MB each
// time, and one write took 1.4 seconds.
//
// The database stamps a number from a sequence on every write of a row (migration 062), whoever writes it —
// a release that does not know the column moves the number too. A reader asks for the number alone; a writer
// locks the row, reads the number, and fetches the snapshot only when it is not the one it already holds.
//
// The snapshot itself is still written whole. That is the next step and it changes how the store is kept.

// stateBlobRevisions is whether cp_state_blobs carries blob_revision. Decided once, after this process applied
// its migrations; a database that does not carry it is used the way it always was.
var stateBlobRevisions atomic.Bool

func noteStateBlobRevisions(ctx context.Context, db *sql.DB) {
	var present bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'cp_state_blobs' AND column_name = 'blob_revision')`).Scan(&present)
	stateBlobRevisions.Store(err == nil && present)
}

func stateBlobRevisionError(err error) error {
	var pgErr *pq.Error
	if errors.As(err, &pgErr) && pgErr.Code == "42703" {
		return blobstore.ErrRevisionUnavailable
	}
	return err
}

// Revision is the number of the write the stored snapshot is from. Zero is a row that is absent or has not
// been written since the number was introduced; a caller never treats zero as a snapshot it already holds.
func (p postgresBlobPersister) Revision(parent context.Context) (int64, error) {
	if !stateBlobRevisions.Load() {
		return 0, blobstore.ErrRevisionUnavailable
	}
	ctx, cancel := context.WithTimeout(parent, cpStateBlobDBTimeout)
	defer cancel()
	var revision int64
	err := p.db.QueryRowContext(ctx, "SELECT blob_revision FROM cp_state_blobs WHERE store_key=$1", p.key).Scan(&revision)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, stateBlobRevisionError(err)
	}
	return revision, nil
}

// LoadWithRevision reads the snapshot and the number of the write it is from, together.
func (p postgresBlobPersister) LoadWithRevision(parent context.Context) ([]byte, int64, error) {
	if !stateBlobRevisions.Load() {
		return nil, 0, blobstore.ErrRevisionUnavailable
	}
	ctx, cancel := context.WithTimeout(parent, cpStateBlobDBTimeout)
	defer cancel()
	var payload []byte
	var revision int64
	err := p.db.QueryRowContext(ctx, "SELECT payload, blob_revision FROM cp_state_blobs WHERE store_key=$1", p.key).Scan(&payload, &revision)
	if err == sql.ErrNoRows {
		return nil, 0, nil
	}
	if err != nil {
		if rerr := stateBlobRevisionError(err); errors.Is(rerr, blobstore.ErrRevisionUnavailable) {
			return nil, 0, rerr
		}
		return nil, 0, fmt.Errorf("load cp_state_blob %q: %w", p.key, err)
	}
	return payload, revision, nil
}

// UpdateRevisionContext is UpdateContext for a caller that may already hold the stored snapshot. The row is
// locked and its number read; edit is told the number and given a way to fetch the snapshot, which it uses
// only when the number is not the one it holds. edit returns the snapshot to store and whether it is to be
// stored. The number of the stored snapshot after the commit is returned.
//
// ErrRevisionUnavailable is returned before anything is begun, and the caller uses UpdateContext.
func (p postgresBlobPersister) UpdateRevisionContext(parent context.Context, edit func(revision int64, load func() ([]byte, error)) ([]byte, bool, error)) (revision int64, err error) {
	if !stateBlobRevisions.Load() {
		return 0, blobstore.ErrRevisionUnavailable
	}
	commitAttempted := false
	defer func() {
		if err != nil && !commitAttempted {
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
	inserted, err := budget.exec(tx, `INSERT INTO cp_state_blobs (store_key,payload,updated_at) VALUES ($1,'{}',now()) ON CONFLICT (store_key) DO NOTHING`, p.key)
	if err != nil {
		return 0, err
	}
	if err := budget.queryRow(tx, `SELECT blob_revision FROM cp_state_blobs WHERE store_key=$1 FOR UPDATE`, p.key).Scan(&revision); err != nil {
		return 0, err
	}
	absent := false
	if n, err := inserted.RowsAffected(); err != nil {
		return 0, err
	} else if n == 1 {
		// The row did not exist. An absent snapshot is nil, distinct from an empty object, and its number is
		// never one a caller holds.
		absent, revision = true, 0
	}
	if err := cpWriteContextError(parent, ctx); err != nil {
		return 0, err
	}
	checked := false
	load := func() ([]byte, error) {
		checked = true
		var raw []byte
		if !absent {
			if err := budget.queryRow(tx, `SELECT payload FROM cp_state_blobs WHERE store_key=$1`, p.key).Scan(&raw); err != nil {
				return nil, err
			}
		}
		// A snapshot never written is not an empty store while its rows hold records (a_store_kept_as_rows.go).
		if snapshotNeverWritten(raw) {
			if err := refuseAWriteOverRecordsKeptAsRows(budget, tx, p.key); err != nil {
				return nil, err
			}
		}
		if absent {
			return nil, nil
		}
		return raw, nil
	}
	updated, store, err := edit(revision, load)
	if err != nil {
		return 0, err
	}
	// ★ AND WHEN THE EDIT DID NOT READ IT (review of 2026-11-19). A control plane that holds the snapshot at this
	// revision writes without reading it. It had read an empty catalog; the catalog's rows were restored beside
	// it without moving the revision, and its next registration wrote a catalog of one record over them — after
	// which a move back to the snapshot removed what had been restored. A write over a snapshot never written is
	// refused while rows hold records, whether or not the edit looked.
	if store && !checked && stateStoresThatCanBeKeptAsRows[p.key] {
		// Whether rows hold records is asked first; only then is the snapshot read, whole, so that what counts as
		// never written does not depend on how long its bytes are (a padded empty object passed a length test,
		// review of 2026-11-19) and an ordinary write does not read a large snapshot to learn nothing.
		records, err := stateRowRecords(func(query string, args ...any) cpSQLRow { return budget.queryRow(tx, query, args...) }, p.key)
		if err != nil {
			return 0, err
		}
		if records > 0 {
			var raw []byte
			if !absent {
				if err := budget.queryRow(tx, `SELECT payload FROM cp_state_blobs WHERE store_key=$1`, p.key).Scan(&raw); err != nil {
					return 0, err
				}
			}
			if snapshotNeverWritten(raw) {
				if err := refuseAWriteOverRecordsKeptAsRows(budget, tx, p.key); err != nil {
					return 0, err
				}
			}
		}
	}
	if store {
		if err := budget.queryRow(tx, `UPDATE cp_state_blobs SET payload=$2,updated_at=now() WHERE store_key=$1 RETURNING blob_revision`, p.key, updated).Scan(&revision); err != nil {
			return 0, err
		}
	} else if absent {
		if err := budget.queryRow(tx, `SELECT blob_revision FROM cp_state_blobs WHERE store_key=$1`, p.key).Scan(&revision); err != nil {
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
	return revision, nil
}
