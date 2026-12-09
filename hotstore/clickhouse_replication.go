package hotstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// clickhouse_replication.go — the hot store is one table copied on every machine that holds the deployment's
// state, not one table per machine.
//
// ★★★ WHAT THIS REPLACES. Every machine with a database ran its own ClickHouse, Edges shipped to whichever
// control plane led, and that control plane wrote its own ClickHouse and read it back. Records therefore landed
// on the machine that led when they arrived, and a log query, a retention sweep and a manual deletion all saw
// only the current leader's share. After leadership moved, the records written before were invisible, and
// retention and deletion never reached them.
//
// ★ THE TABLE IS A ReplicatedMergeTree, coordinated by the Keeper built into each machine's ClickHouse, whose
// members are the machines that hold the deployment's state. Inserts, deletions and dropped partitions are
// replicated; a machine that was away catches up when it returns, including the deletions it missed.
//
// ★★ THE CONTROL PLANE CREATES THE TABLE, NOT THE SERVER'S FIRST-BOOT SCRIPT. A replicated table cannot be
// created until a majority of Keeper members is running, and the machines of a deployment start one at a
// time. So the control plane decides, at startup and every minute after:
//
//   - no table, Keeper usable          → create the replicated tables
//   - no table, Keeper not usable yet  → create the local tables, so records are kept from the first minute
//   - local table, Keeper usable       → move it into the replicated table (convertLocal)
//   - local table, no Keeper configured → stay local and say so
//
// The move is resumable at every step: the local table is renamed first, copied partition by partition, and
// dropped only after every record it held has been counted in the replicated table.

const (
	replicationKeeperRoot = "/clickhouse/tables"
	beforeReplication     = "_before_replication"
)

// LogStoreReplication is what this control plane's log store is, for the deployment check and the Console.
type LogStoreReplication struct {
	// Mode is "replicated", "local", or "missing".
	Mode string `json:"mode"`
	// Waiting names why a local store is not replicated yet: "keeper_not_configured" (a ClickHouse with no
	// Keeper, which stays local), "keeper_unavailable" (fewer than a majority of members are running), or
	// "another_control_plane_is_moving_it". Empty when replicated.
	Waiting string `json:"waiting,omitempty"`
	// Moving is true while records written before replication are still being copied in.
	Moving   bool                 `json:"moving"`
	Replicas []LogStoreReplicaRow `json:"replicas,omitempty"`
	// LastError is the last step that failed, without query text or credentials.
	LastError string `json:"last_error,omitempty"`
	CheckedAt string `json:"checked_at"`
}

// LogStoreReplicaRow is one replicated table as this machine's replica sees it.
type LogStoreReplicaRow struct {
	Table          string `json:"table"`
	Replica        string `json:"replica"`
	ReadOnly       bool   `json:"read_only"`
	ActiveReplicas int    `json:"active_replicas"`
	TotalReplicas  int    `json:"total_replicas"`
	QueueSize      int    `json:"queue_size"`
	AbsoluteDelay  int    `json:"absolute_delay_seconds"`
}

// LockFunc takes the deployment-wide lock that lets one control plane move a local table at a time. ok=false
// means another holds it. A nil LockFunc runs unlocked, which is right only where one control plane exists.
type LockFunc func(ctx context.Context) (release func(), ok bool, err error)

func (s *ClickHouseStore) rollupName() string     { return s.table + "_rollup_5m" }
func (s *ClickHouseStore) rollupViewName() string { return s.table + "_rollup_5m_mv" }

func (s *ClickHouseStore) eventsDDL(replicated bool) string {
	engine := "MergeTree"
	dedupe := "non_replicated_deduplication_window = 10000"
	if replicated {
		engine = fmt.Sprintf("ReplicatedMergeTree('%s/%s/%s', '{replica}')", replicationKeeperRoot, s.database, s.table)
		dedupe = "replicated_deduplication_window = 10000"
	}
	return `CREATE TABLE IF NOT EXISTS ` + s.qualified() + ` (
    event_id         String,
    retention_id     UUID DEFAULT generateUUIDv4(),
    inserted_at      DateTime64(9, 'UTC') DEFAULT now64(9, 'UTC'),
    tenant_id        LowCardinality(String),
    edge_region_id   LowCardinality(String),
    ts               DateTime64(3, 'UTC'),
    stream           LowCardinality(String),
    finding_type     LowCardinality(String),
    action           LowCardinality(String),
    application_id   String,
    user_id          String,
    device_id        String,
    destination      String,
    identifier_types Array(String),
    instance_class   LowCardinality(String),
    rule_id          String,
    raw              String
)
ENGINE = ` + engine + `
PARTITION BY (tenant_id, edge_region_id, toYYYYMMDD(ts))
ORDER BY (tenant_id, edge_region_id, ts, event_id)
SETTINGS ` + dedupe
}

func (s *ClickHouseStore) rollupDDL(replicated bool) string {
	engine := "AggregatingMergeTree"
	if replicated {
		engine = fmt.Sprintf("ReplicatedAggregatingMergeTree('%s/%s/%s', '{replica}')", replicationKeeperRoot, s.database, s.rollupName())
	}
	return `CREATE TABLE IF NOT EXISTS ` + s.database + "." + s.rollupName() + ` (
    tenant_id     LowCardinality(String),
    bucket        DateTime,
    stream        LowCardinality(String),
    finding_type  LowCardinality(String),
    action        LowCardinality(String),
    events        SimpleAggregateFunction(sum, UInt64),
    users         AggregateFunction(uniq, String),
    destinations  AggregateFunction(uniq, String),
    devices       AggregateFunction(uniq, String)
)
ENGINE = ` + engine + `
PARTITION BY (tenant_id, toYYYYMMDD(bucket))
ORDER BY (tenant_id, bucket, stream, finding_type, action)`
}

func (s *ClickHouseStore) rollupViewDDL() string {
	return `CREATE MATERIALIZED VIEW IF NOT EXISTS ` + s.database + "." + s.rollupViewName() + ` TO ` + s.database + "." + s.rollupName() + ` AS
SELECT
    tenant_id,
    toStartOfFiveMinutes(ts)  AS bucket,
    stream,
    finding_type,
    action,
    toUInt64(count())         AS events,
    uniqState(user_id)        AS users,
    uniqState(destination)    AS destinations,
    uniqState(device_id)      AS devices
FROM ` + s.qualified() + `
GROUP BY tenant_id, bucket, stream, finding_type, action`
}

// clickHouseCode is the server's exception code inside an HTTP error, or 0.
var clickHouseCodePattern = regexp.MustCompile(`Code: (\d+)\.`)

func clickHouseCode(err error) int {
	var httpErr *ClickHouseHTTPError
	if !errors.As(err, &httpErr) {
		return 0
	}
	m := clickHouseCodePattern.FindStringSubmatch(httpErr.Message)
	if len(m) != 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

const (
	chUnknownTable = 60
	// chUnfinished is ALTER … DELETE with mutations_sync=2 while a replica is inactive: the mutation is
	// recorded in Keeper and done on every active replica, and the inactive ones do it when they return.
	chUnfinished = 341
)

// mutationRegisteredElsewherePending reports whether err is only "an inactive replica will do it later".
func mutationRegisteredElsewherePending(err error) bool {
	return clickHouseCode(err) == chUnfinished
}

type logStoreTables struct {
	engines map[string]string // name -> engine, for the tables and view this store owns
}

func (t logStoreTables) has(name string) bool { _, ok := t.engines[name]; return ok }
func (t logStoreTables) replicated(name string) bool {
	return strings.HasPrefix(t.engines[name], "Replicated")
}

func (s *ClickHouseStore) readLogStoreTables(ctx context.Context) (logStoreTables, error) {
	names := []string{s.table, s.rollupName(), s.rollupViewName(), s.table + beforeReplication, s.rollupName() + beforeReplication}
	params := map[string]string{"db": s.database}
	var bound []string
	for i, n := range names {
		params[fmt.Sprintf("n%d", i)] = n
		bound = append(bound, fmt.Sprintf("{n%d:String}", i))
	}
	b, err := s.exec(ctx, "SELECT name, engine FROM system.tables WHERE database={db:String} AND name IN ("+
		strings.Join(bound, ",")+") FORMAT JSONEachRow", params)
	if err != nil {
		return logStoreTables{}, err
	}
	out := logStoreTables{engines: map[string]string{}}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row struct{ Name, Engine string }
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return logStoreTables{}, fmt.Errorf("read the log store's tables: %w", err)
		}
		out.engines[row.Name] = row.Engine
	}
	return out, nil
}

// keeperState is "usable", "not_configured" or "unavailable".
func (s *ClickHouseStore) keeperState(ctx context.Context) (string, error) {
	// Bounded: without a majority the session is retried for longer than any caller should wait (measured: over
	// 30 seconds), and "not yet" is the whole answer needed.
	_, err := s.execWithSettings(ctx, "SELECT count() FROM system.zookeeper WHERE path = '/' FORMAT TabSeparatedRaw", nil,
		map[string]string{"max_execution_time": "5"})
	switch {
	case err == nil:
		return "usable", nil
	case clickHouseCode(err) == chUnknownTable:
		// system.zookeeper exists only when the server has a Keeper to talk to.
		return "not_configured", nil
	default:
		var httpErr *ClickHouseHTTPError
		if errors.As(err, &httpErr) {
			return "unavailable", nil
		}
		return "", err // the server itself did not answer
	}
}

// EnsureReplicated takes this store one step nearer to replicated and reports what it is.
func (s *ClickHouseStore) EnsureReplicated(ctx context.Context, lock LockFunc) (LogStoreReplication, error) {
	state := LogStoreReplication{CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	if err := s.CheckInsertTarget(ctx); err != nil {
		return s.failed(state, "read the log store's tables", err)
	}
	tables, err := s.readLogStoreTables(ctx)
	if err != nil {
		return s.failed(state, "read the log store's tables", err)
	}
	if s.allReplicated(tables) {
		return s.describe(ctx, state, tables)
	}
	keeper, err := s.keeperState(ctx)
	if err != nil {
		return s.failed(state, "ask the log store whether it has a Keeper", err)
	}
	if keeper != "usable" {
		// Keep records from the first minute: a table that is not there loses every insert.
		if !tables.has(s.table) {
			if err := s.createTables(ctx, false); err != nil {
				return s.failed(state, "create the local log store tables", err)
			}
			if tables, err = s.readLogStoreTables(ctx); err != nil {
				return s.failed(state, "read the log store's tables", err)
			}
		}
		state.Waiting = map[string]string{"not_configured": "keeper_not_configured", "unavailable": "keeper_unavailable"}[keeper]
		return s.describe(ctx, state, tables)
	}
	release := func() {}
	if lock != nil {
		r, ok, lerr := lock(ctx)
		if lerr != nil {
			return s.failed(state, "take the log store move lock", lerr)
		}
		if !ok {
			state.Waiting = "another_control_plane_is_moving_it"
			return s.describe(ctx, state, tables)
		}
		release = r
	}
	defer release()
	// Re-read under the lock: another control plane may have finished while this one waited.
	if tables, err = s.readLogStoreTables(ctx); err != nil {
		return s.failed(state, "read the log store's tables", err)
	}
	if err := s.convertLocal(ctx, tables); err != nil {
		state.Moving = true
		return s.failed(state, "move the local log store into the replicated one", err)
	}
	if tables, err = s.readLogStoreTables(ctx); err != nil {
		return s.failed(state, "read the log store's tables", err)
	}
	return s.describe(ctx, state, tables)
}

func (s *ClickHouseStore) allReplicated(t logStoreTables) bool {
	return t.replicated(s.table) && t.replicated(s.rollupName()) && t.has(s.rollupViewName()) &&
		!t.has(s.table+beforeReplication) && !t.has(s.rollupName()+beforeReplication)
}

// logStoreSwapLimit bounds how long this control plane's inserts wait while its tables are swapped.
const logStoreSwapLimit = 2 * time.Minute

// holdingInserts runs swap with this store's inserts held.
//
// ★ AN INSERT BETWEEN A NEW EVENTS TABLE AND ITS VIEW IS NEVER COUNTED (review of 2026-11-16, reproduced on a real
// ClickHouse). The tables and the view that feeds the rollup are created one statement at a time, and the
// batching ingestor keeps writing while they are: a batch that landed after the events table and before the view
// was stored and acknowledged, and was missing from the rollup for good — the copy re-counts only what came from
// the local table. Only this machine's control plane inserts into this machine's tables, and a record copied to
// it from another replica was counted by that replica's view, so holding this store's inserts closes the gap.
// The other machines' control planes keep writing to their own.
//
// ★ AND A SWAP THAT FAILS LEAVES THEM REFUSED (re-review of 2026-11-16, reproduced on a real ClickHouse). The
// hold ends when the swap returns, whatever it returned. When the view could not be created after the new
// events table was, inserts resumed into a table nothing counted, and the next move re-counted only the local
// table: events=2, rollup=1, for good. Now an insert is refused — an error, so the batching ingestor keeps it
// in its bounded backlog and writes it later — from the moment a swap begins until one finishes, or until
// this store reads the events table, the rollup and the view all present. The hold itself stays bounded.
func (s *ClickHouseStore) holdingInserts(ctx context.Context, swap func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, logStoreSwapLimit)
	defer cancel()
	if s.writes != nil {
		s.writes.Lock()
		defer s.writes.Unlock()
	}
	s.markComplete(false)
	if err := swap(ctx); err != nil {
		return err
	}
	s.markComplete(true)
	return nil
}

// tablesComplete reports whether t holds this store's events table, its rollup and the view between them.
func (s *ClickHouseStore) tablesComplete(t logStoreTables) bool {
	return t.has(s.table) && t.has(s.rollupName()) && t.has(s.rollupViewName())
}

// logStoreCheckLimit bounds one read of this machine's tables, during which this store's inserts wait.
const logStoreCheckLimit = 10 * time.Second

// CheckInsertTarget reads this machine's tables and refuses inserts if the events table is there without its
// view — what a control plane finds when it restarts after a swap that failed. Called before the first insert,
// by the first insert when that failed, and by EnsureReplicated at each step.
//
// ★ THE READ AND WHAT IS DONE WITH IT ARE ONE STEP, EXCLUSIVE WITH A SWAP (fourth review of 2026-11-16,
// reproduced with the batching ingestor on a real ClickHouse). The tables were read first and the lock taken
// after. An insert's own check read "everything is here", the move then renamed the tables and failed at the
// view, and the old answer arrived and marked the store complete over the move's refusal: 1,000 records went
// into the table without its view (events=1,001, rollup=1). Read under the same lock a swap holds, an answer
// is never older than the last swap: the check finishes before a swap begins, or begins after it ended.
func (s *ClickHouseStore) CheckInsertTarget(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, logStoreCheckLimit)
	defer cancel()
	if s.writes != nil {
		s.writes.Lock()
		defer s.writes.Unlock()
	}
	tables, err := s.readLogStoreTables(ctx)
	if err != nil {
		return err
	}
	s.markComplete(s.tablesComplete(tables))
	return nil
}

func (s *ClickHouseStore) createTables(ctx context.Context, replicated bool) error {
	return s.holdingInserts(ctx, func(ctx context.Context) error { return s.createTablesHeld(ctx, replicated) })
}

// createTablesHeld creates the events table, the rollup and the view between them; inserts must be held.
func (s *ClickHouseStore) createTablesHeld(ctx context.Context, replicated bool) error {
	if replicated {
		for _, table := range []string{s.table, s.rollupName()} {
			if err := s.clearAReplicaThisMachineLeftBehind(ctx, table); err != nil {
				return err
			}
		}
	}
	for _, ddl := range []string{s.eventsDDL(replicated), s.rollupDDL(replicated), s.rollupViewDDL()} {
		if _, err := s.execLong(ctx, ddl, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// keeperName is what may be written into a SYSTEM statement, which takes no bound parameters: the names this
// deployment gives replicas and tables, and the path made of them.
var keeperName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// clearAReplicaThisMachineLeftBehind removes, from the Keeper, a replica of table under this machine's own replica
// name when this machine holds no such table — what an earlier life of this machine left there.
//
// ★★★ A MACHINE THAT JOINS AGAIN COULD NOT CREATE ITS TABLES (2026-12-05, restore walk on a three-region lab). A
// machine's first attempt to join failed and it was emptied and joined again. The Keeper still held its replica
// from the first attempt, so creating the replicated table answered REPLICA_ALREADY_EXISTS every minute, the
// machine kept no copy of any record, and the deployment check said 2 of 3. Losing one machine of three places and
// joining it again does the same. The replica named for this machine, of a table this machine does not have, can
// only be its own earlier one, and it holds nothing this machine still has.
//
// ★ NOT WHEN IT IS ACTIVE. A replica that is active is a running server using this name — two machines given one
// name — and removing it would take that server's copy out of the table. That is refused, loudly.
func (s *ClickHouseStore) clearAReplicaThisMachineLeftBehind(ctx context.Context, table string) error {
	held, err := s.exec(ctx, "SELECT count() FROM system.tables WHERE database = {db:String} AND name = {t:String} "+
		"FORMAT TabSeparatedRaw", map[string]string{"db": s.database, "t": table})
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(held)) != "0" {
		return nil // this machine has the table: its replica is its own, in use
	}
	macro, err := s.exec(ctx, "SELECT getMacro('replica') FORMAT TabSeparatedRaw", nil)
	if err != nil {
		return nil // no replica name to clear for (a server without the macro does not replicate)
	}
	replica := strings.TrimSpace(string(macro))
	path := replicationKeeperRoot + "/" + s.database + "/" + table
	if replica == "" || !keeperName.MatchString(replica) || !keeperName.MatchString(s.database) || !keeperName.MatchString(table) {
		return nil
	}
	left, err := s.exec(ctx, "SELECT count() FROM system.zookeeper WHERE path = {p:String} AND name = {n:String} "+
		"FORMAT TabSeparatedRaw", map[string]string{"p": path + "/replicas", "n": replica})
	if err != nil || strings.TrimSpace(string(left)) == "0" {
		return nil // nothing there, or the table was never made: CREATE decides
	}
	active, err := s.exec(ctx, "SELECT count() FROM system.zookeeper WHERE path = {p:String} AND name = 'is_active' "+
		"FORMAT TabSeparatedRaw", map[string]string{"p": path + "/replicas/" + replica})
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(active)) != "0" {
		return fmt.Errorf("the log store's replica %q of %s is active on another server, and this machine has no "+
			"such table: two machines carry the same replica name — give this machine its own", replica, table)
	}
	if _, err := s.execLong(ctx, "SYSTEM DROP REPLICA '"+replica+"' FROM ZKPATH '"+path+"'", nil, nil); err != nil {
		return fmt.Errorf("remove the replica %q of %s that an earlier life of this machine left: %w", replica, table, err)
	}
	return nil
}

// convertLocal moves a local table into the replicated one. Every step can be repeated.
func (s *ClickHouseStore) convertLocal(ctx context.Context, t logStoreTables) error {
	db := s.database
	oldEvents, oldRollup := s.table+beforeReplication, s.rollupName()+beforeReplication
	localEvents := t.has(s.table) && !t.replicated(s.table)
	localRollup := t.has(s.rollupName()) && !t.replicated(s.rollupName())
	if (localEvents && t.has(oldEvents)) || (localRollup && t.has(oldRollup)) {
		// Two local generations at once is not a state this code produces; moving either could lose the other.
		return fmt.Errorf("both %s and %s are local tables; resolve by hand before replication can continue", s.table, oldEvents)
	}
	// From dropping the old view to creating the new one, this control plane's inserts wait: none can land in a
	// table being renamed, or in the new events table before its view exists.
	if err := s.holdingInserts(ctx, func(ctx context.Context) error {
		if localEvents || localRollup {
			// The view writes into the rollup table; it goes first so nothing is counted into a table being renamed.
			if _, err := s.execLong(ctx, "DROP VIEW IF EXISTS "+db+"."+s.rollupViewName(), nil, nil); err != nil {
				return err
			}
			var renames []string
			if localEvents {
				renames = append(renames, db+"."+s.table+" TO "+db+"."+oldEvents)
			}
			if localRollup {
				renames = append(renames, db+"."+s.rollupName()+" TO "+db+"."+oldRollup)
			}
			if _, err := s.execLong(ctx, "RENAME TABLE "+strings.Join(renames, ", "), nil, nil); err != nil {
				return err
			}
		}
		return s.createTablesHeld(ctx, true)
	}); err != nil {
		return err
	}
	if t.has(oldEvents) || localEvents {
		if err := s.copyBeforeReplication(ctx, oldEvents); err != nil {
			return err
		}
		if _, err := s.execLong(ctx, "DROP TABLE IF EXISTS "+db+"."+oldEvents, nil, nil); err != nil {
			return err
		}
	}
	// The rollup is rebuilt by the view from the records copied above, so the old one is not carried: carrying
	// it as well would count every copied record twice. What is lost is the five-minute buckets of records
	// that retention had already removed from the events table.
	if _, err := s.execLong(ctx, "DROP TABLE IF EXISTS "+db+"."+oldRollup, nil, nil); err != nil {
		return err
	}
	return nil
}

// recordKey identifies a record across machines: the stream and its event id, or, for a record without one,
// its time and content.
const recordKey = `if(event_id != '', concat('id:', stream, ':', event_id), concat('raw:', stream, ':', toString(ts), ':', toString(cityHash64(raw))))`

// logStoreCatchUpLimit is how long a move waits for this machine's replica to fetch what the others copied
// before it gives up this round; the next step tries again.
var logStoreCatchUpLimit = 2 * time.Minute

func (s *ClickHouseStore) copyBeforeReplication(ctx context.Context, oldEvents string) error {
	db := s.database
	// ★ THE COMPARISON READS THIS MACHINE'S REPLICA, SO IT MUST FIRST HOLD WHAT THE OTHERS COPIED (review of
	// 2026-11-16, reproduced on a real ClickHouse). The lock lets one control plane move at a time, but another
	// control plane's copy reaches this replica by an asynchronous fetch. A replica still fetching found the
	// shared record missing, copied it again, and the duplicate stayed after both replicas caught up (2 rows,
	// 1 event id), counted twice in every total. So the replica first fetches every part already in the
	// replication log; when it cannot within the limit, the move stops here, copies nothing, and is tried again.
	if _, err := s.execLong(ctx, "SYSTEM SYNC REPLICA "+s.qualified()+" LIGHTWEIGHT", nil,
		map[string]string{"receive_timeout": strconv.Itoa(int(logStoreCatchUpLimit / time.Second))}); err != nil {
		return fmt.Errorf("this machine's replica has not yet fetched the records other control planes moved in: %w", err)
	}
	cols, err := s.sharedColumns(ctx, oldEvents, s.table)
	if err != nil {
		return err
	}
	b, err := s.execLong(ctx, "SELECT DISTINCT tenant_id, edge_region_id, toYYYYMMDD(ts) AS day FROM "+db+"."+oldEvents+
		" ORDER BY tenant_id, edge_region_id, day FORMAT JSONEachRow", nil, nil)
	if err != nil {
		return err
	}
	type partition struct {
		Tenant string `json:"tenant_id"`
		Region string `json:"edge_region_id"`
		Day    uint32 `json:"day"`
	}
	var parts []partition
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var p partition
		if err := json.Unmarshal([]byte(line), &p); err != nil {
			return fmt.Errorf("read a partition of the local log store: %w", err)
		}
		parts = append(parts, p)
	}
	list := strings.Join(cols, ", ")
	for _, p := range parts {
		params := map[string]string{"t": p.Tenant, "r": p.Region, "d": strconv.FormatUint(uint64(p.Day), 10)}
		in := " WHERE tenant_id={t:String} AND edge_region_id={r:String} AND toYYYYMMDD(ts)={d:UInt32}"
		missing := recordKey + " NOT IN (SELECT " + recordKey + " FROM " + s.qualified() + in + ")"
		// insert_deduplicate=0: what is copied is decided by the comparison above, not by block hashes.
		if _, err := s.execLong(ctx, "INSERT INTO "+s.qualified()+" ("+list+") SELECT "+list+" FROM "+db+"."+oldEvents+in+" AND "+missing,
			params, map[string]string{"insert_deduplicate": "0"}); err != nil {
			return err
		}
		left, err := s.execLong(ctx, "SELECT count() FROM "+db+"."+oldEvents+in+" AND "+missing+" FORMAT TabSeparatedRaw", params, nil)
		if err != nil {
			return err
		}
		if n := strings.TrimSpace(string(left)); n != "0" {
			return fmt.Errorf("%s records of %s/%s/%d are not in the replicated log store after copying", n, p.Tenant, p.Region, p.Day)
		}
	}
	return nil
}

func (s *ClickHouseStore) sharedColumns(ctx context.Context, from, to string) ([]string, error) {
	b, err := s.exec(ctx, "SELECT name FROM system.columns WHERE database={db:String} AND table={from:String} AND name IN "+
		"(SELECT name FROM system.columns WHERE database={db:String} AND table={to:String}) ORDER BY position FORMAT TabSeparatedRaw",
		map[string]string{"db": s.database, "from": from, "to": to})
	if err != nil {
		return nil, err
	}
	var cols []string
	for _, c := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if c = strings.TrimSpace(c); c != "" {
			cols = append(cols, c)
		}
	}
	if len(cols) == 0 {
		return nil, fmt.Errorf("the local log store %s shares no columns with %s", from, to)
	}
	return cols, nil
}

// describe fills the mode and the replica rows.
func (s *ClickHouseStore) describe(ctx context.Context, state LogStoreReplication, t logStoreTables) (LogStoreReplication, error) {
	switch {
	case !t.has(s.table):
		state.Mode = "missing"
	case t.replicated(s.table):
		state.Mode = "replicated"
	default:
		state.Mode = "local"
	}
	state.Moving = state.Moving || t.has(s.table+beforeReplication)
	if state.Mode != "replicated" {
		return state, nil
	}
	b, err := s.execWithSettings(ctx, "SELECT table, replica_name, is_readonly, active_replicas, total_replicas, queue_size, absolute_delay "+
		"FROM system.replicas WHERE database={db:String} AND table IN ({a:String},{b:String}) ORDER BY table FORMAT JSONEachRow",
		map[string]string{"db": s.database, "a": s.table, "b": s.rollupName()},
		map[string]string{"output_format_json_quote_64bit_integers": "0", "max_execution_time": "10"})
	if err != nil {
		return s.failed(state, "read the replicas", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row struct {
			Table          string `json:"table"`
			Replica        string `json:"replica_name"`
			ReadOnly       uint8  `json:"is_readonly"`
			ActiveReplicas uint8  `json:"active_replicas"`
			TotalReplicas  uint8  `json:"total_replicas"`
			QueueSize      uint32 `json:"queue_size"`
			AbsoluteDelay  uint64 `json:"absolute_delay"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return s.failed(state, "read the replicas", err)
		}
		state.Replicas = append(state.Replicas, LogStoreReplicaRow{
			Table: row.Table, Replica: row.Replica, ReadOnly: row.ReadOnly != 0,
			ActiveReplicas: int(row.ActiveReplicas), TotalReplicas: int(row.TotalReplicas),
			QueueSize: int(row.QueueSize), AbsoluteDelay: int(row.AbsoluteDelay),
		})
	}
	return state, nil
}

func (s *ClickHouseStore) failed(state LogStoreReplication, step string, err error) (LogStoreReplication, error) {
	code := clickHouseCode(err)
	state.LastError = step
	if code != 0 {
		state.LastError = fmt.Sprintf("%s (ClickHouse code %d)", step, code)
	}
	return state, fmt.Errorf("%s: %w", step, err)
}

// execLong is exec for statements whose length follows the data: a copy of a large partition must not be cut
// at the 30-second limit queries use. The caller's context still bounds it.
func (s *ClickHouseStore) execLong(ctx context.Context, sql string, params, settings map[string]string) ([]byte, error) {
	long := *s
	long.client = &http.Client{Timeout: 0, Transport: s.client.Transport}
	return long.execWithSettings(ctx, sql, params, settings)
}
