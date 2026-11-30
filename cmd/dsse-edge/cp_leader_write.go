package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// errCPLeadershipChanged: the request was admitted in a term this process no
// longer holds (or never held: a standby). Retrying here cannot succeed; the
// request belongs on the current leader.
var errCPLeadershipChanged = errors.New("control-plane leadership changed before saving")

type cpWriteLeaseKey struct{}
type cpWriteLease struct {
	elector *cpLeaderElector
	epoch   int64
}

// Capture before authentication/body decoding. Reacquiring leadership cannot
// authorize a request that was admitted in a previous term.
func captureCPWriteLease(ctx context.Context) context.Context {
	if _, captured := ctx.Value(cpWriteLeaseKey{}).(cpWriteLease); captured {
		return ctx
	}
	e := cpLeaderElectorInstance
	if e == nil {
		return ctx
	}
	// Capture the published term without joining a busy SQL writer. The epoch
	// changes across promotions; observing a transition fails closed. The
	// transaction checks this exact term again under the session lock.
	lease := cpWriteLease{elector: e}
	epoch := e.leaderSince.Load()
	if ctx.Err() == nil && e.IsLeader() && e.leaderSince.Load() == epoch {
		lease.epoch = epoch
	}
	return context.WithValue(ctx, cpWriteLeaseKey{}, lease)
}

// Use the session which owns the advisory lock, not a separate pool connection.
// release waits for this transaction; session loss aborts the transaction before
// a peer can acquire the lock. Call finish only after commit/rollback.
func beginCPWriteTransaction(ctx context.Context, fallback *sql.DB) (*sql.Tx, func(), error) {
	return beginCPWriteTransactionOptions(ctx, fallback, nil)
}

func beginCPWriteTransactionOptions(ctx context.Context, fallback *sql.DB, options *sql.TxOptions) (*sql.Tx, func(), error) {
	return beginCPWriteTransactionContexts(ctx, ctx, fallback, options)
}

// Admission/writer waiting retains the request context even when a caller
// supplies a separate, server-budgeted SQL context for the active transaction.
func beginCPWriteTransactionContexts(ctx, sqlCtx context.Context, fallback *sql.DB, options *sql.TxOptions) (*sql.Tx, func(), error) {
	lease, ok := ctx.Value(cpWriteLeaseKey{}).(cpWriteLease)
	if !ok {
		// Also covers background writers without an HTTP request lease.
		if err := cpLeaderElectorInstance.checkQuorum(ctx); err != nil {
			return nil, func() {}, err
		}
		tx, err := fallback.BeginTx(sqlCtx, options)
		return tx, func() {}, err
	}
	e := lease.elector
	waitCtx, cancelWait := context.WithTimeout(ctx, cpStateBlobDBTimeout)
	err := e.mu.LockContext(waitCtx)
	cancelWait()
	if err != nil {
		return nil, func() {}, fmt.Errorf("control-plane writer wait: %w", err)
	}
	if lease.epoch == 0 || !e.IsLeader() || e.conn == nil || e.leaderSince.Load() != lease.epoch {
		e.mu.Unlock()
		return nil, func() {}, errCPLeadershipChanged
	}
	// Waiting for another writer must not turn an old quorum observation into
	// authority for a new transaction.
	if err := e.checkQuorum(ctx); err != nil {
		e.mu.Unlock()
		return nil, func() {}, err
	}
	// ★ database/sql IS GIVEN A CONTEXT THAT NEVER ENDS (2026-11-16, measured). When a transaction's own context
	// ends, database/sql rolls it back on another goroutine, and Rollback() then returns "already rolled back"
	// before the ROLLBACK has run — so the next writer's BEGIN reached this session inside the aborted
	// transaction ("unexpected transaction status in a failed transaction"), or two goroutines used the session
	// at once and it was closed. The caller's context still governs: its deadline bounds the statements on the
	// server and its end refuses the commit (the_leaders_session_outlives_its_callers.go), and the transaction is
	// rolled back here, synchronously, before the next writer may use the session.
	tx, err := e.conn.BeginTx(withLeaderSessionCaller(sqlCtx), options)
	if err != nil {
		e.mu.Unlock()
		return nil, func() {}, err
	}
	return tx, func() {
		_ = tx.Rollback() // after a commit this is a no-op; otherwise it ends the transaction before unlocking
		e.mu.Unlock()
	}, nil
}
