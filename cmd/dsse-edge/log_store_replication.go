package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/hotstore"
)

// log_store_replication.go — this control plane's share of making the deployment's log store one store.
//
// ★★★ WHY EVERY CONTROL PLANE, AND WHY A LOCK. Each machine that holds the deployment's state runs a ClickHouse,
// and the control plane beside it is the only process that reaches it. So every control plane takes its own
// machine's store toward replicated (hotstore.EnsureReplicated): it creates the tables, or moves a local table
// from an earlier release into the replicated one once a majority of Keeper members is running. Two control
// planes moving at once could both copy a record that reached both machines; the database's advisory lock lets
// one move at a time.
//
// ★ IT DOES NOT HOLD STARTUP. The step runs beside the control plane, at startup and every minute, and its
// answer is reported in /admin/hot-store/health — a store still waiting for its Keeper majority is a degraded
// log view, not a control plane that cannot start.

// logStoreMoveLockKey is the advisory lock one control plane holds while it moves a local table.
const logStoreMoveLockKey int64 = 0x4453_5345_4c4f_4752 // "DSSELOGR"

// logStoreReplicationInterval is how often a settled store is looked at; logStoreReplicationSettling is how
// often one that is not yet the replicated store is. ★ ONE MINUTE WAS TOO SLOW TO SETTLE (measured on a fresh
// three-region install): the last machine to start keeps a local table until its next step, and the install's
// own closing check ran inside that minute and saw one replica of three.
const (
	logStoreReplicationInterval = time.Minute
	logStoreReplicationSettling = 10 * time.Second
)

func startLogStoreReplication(ctx context.Context, store *hotstore.ClickHouseStore, lockDSN string, monitor *hotStoreAppendMirrorMonitor) <-chan struct{} {
	done := make(chan struct{})
	var db *sql.DB
	var lock hotstore.LockFunc
	if dsn := strings.TrimSpace(lockDSN); dsn != "" {
		opened, err := openPostgresBounded(dsn)
		if err != nil {
			// Without the lock two control planes could copy the same record: the move waits for it.
			lock = func(context.Context) (func(), bool, error) { return nil, false, err }
		} else {
			db, lock = opened, advisoryMoveLock(opened)
		}
	}
	go func() {
		defer close(done)
		if db != nil {
			defer db.Close()
		}
		last := ""
		for {
			stepCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
			state, err := store.EnsureReplicated(stepCtx, lock)
			cancel()
			monitor.SetReplication(state)
			said := fmt.Sprintf("%s|%s|%s|%v", state.Mode, state.Waiting, state.LastError, state.Moving)
			if said != last {
				switch {
				case err != nil:
					log.Printf("log store replication: %v (tried again every %s)", err, logStoreReplicationSettling)
				case state.Mode == "replicated" && !state.Moving:
					log.Printf("log store replication: this machine's store is the deployment's replicated store (%s)", replicaSummary(state))
				default:
					log.Printf("log store replication: mode=%s waiting=%s moving=%v", state.Mode, state.Waiting, state.Moving)
				}
				last = said
			}
			wait := logStoreReplicationInterval
			if err != nil || state.Mode != "replicated" || state.Moving || (state.Waiting != "" && state.Waiting != "keeper_not_configured") {
				wait = logStoreReplicationSettling
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
	return done
}

func replicaSummary(state hotstore.LogStoreReplication) string {
	var parts []string
	for _, r := range state.Replicas {
		parts = append(parts, fmt.Sprintf("%s %d/%d active", r.Table, r.ActiveReplicas, r.TotalReplicas))
	}
	return strings.Join(parts, ", ")
}

// advisoryMoveLock holds the lock on its own connection for as long as the move runs. nil db runs unlocked.
func advisoryMoveLock(db *sql.DB) hotstore.LockFunc {
	if db == nil {
		return nil
	}
	return func(ctx context.Context) (func(), bool, error) {
		conn, err := db.Conn(ctx)
		if err != nil {
			return nil, false, err
		}
		var got bool
		if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", logStoreMoveLockKey).Scan(&got); err != nil {
			conn.Close()
			return nil, false, err
		}
		if !got {
			conn.Close()
			return nil, false, nil
		}
		return func() {
			unlockCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _ = conn.ExecContext(unlockCtx, "SELECT pg_advisory_unlock($1)", logStoreMoveLockKey)
			conn.Close()
		}, true, nil
	}
}
