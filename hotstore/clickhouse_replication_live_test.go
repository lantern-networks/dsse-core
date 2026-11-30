package hotstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// The live half: three ClickHouse servers whose embedded Keeper members are each other, as the installer
// configures them. Set CLICKHOUSE_REPLICATION_TEST_ENDPOINTS to their HTTP endpoints, comma-separated.
//
// It walks the move from 0.4.3: two machines each holding a local table, with ten records that reached both
// (a shipment replayed to a new leader after a failover), and a third machine holding nothing.
func liveReplicationStores(t *testing.T) []*ClickHouseStore {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv("CLICKHOUSE_REPLICATION_TEST_ENDPOINTS"))
	if raw == "" {
		t.Skip("CLICKHOUSE_REPLICATION_TEST_ENDPOINTS not set")
	}
	table := fmt.Sprintf("rt_%d", time.Now().UnixNano())
	user := valueOr(os.Getenv("CLICKHOUSE_TEST_USER"), "dsse")
	pass := valueOr(os.Getenv("CLICKHOUSE_TEST_PASSWORD"), "dsse-lab")
	var out []*ClickHouseStore
	for _, e := range strings.Split(raw, ",") {
		out = append(out, NewClickHouseStore(strings.TrimSpace(e), user, pass, "dsse", table))
	}
	if len(out) < 3 {
		t.Fatalf("need three endpoints, got %d", len(out))
	}
	t.Cleanup(func() {
		for _, s := range out {
			for _, name := range []string{s.rollupViewName(), s.table, s.rollupName(), s.table + beforeReplication, s.rollupName() + beforeReplication} {
				_, _ = s.exec(context.Background(), "DROP TABLE IF EXISTS "+s.database+"."+name+" SYNC", nil)
			}
		}
	})
	return out
}

func liveRecords(stream, prefix string, n int) []IngestRecord {
	var out []IngestRecord
	at := time.Date(2026, 11, 14, 3, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		out = append(out, IngestRecord{Stream: stream, ReceivedAt: at, Row: map[string]any{
			"event_id": fmt.Sprintf("%s-%d", prefix, i), "tenant_id": "tenant_live", "edge_region_id": "region-a",
			"ts": at.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano), "decision": "allow",
		}})
	}
	return out
}

func liveCount(t *testing.T, s *ClickHouseStore, sql string) string {
	t.Helper()
	b, err := s.exec(context.Background(), sql+" FORMAT TabSeparatedRaw", nil)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return strings.TrimSpace(string(b))
}

func mutexLock() LockFunc {
	var mu sync.Mutex
	return func(context.Context) (func(), bool, error) {
		if !mu.TryLock() {
			return nil, false, nil
		}
		return mu.Unlock, true, nil
	}
}

func waitForCount(t *testing.T, s *ClickHouseStore, sql, want string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	got := ""
	for time.Now().Before(deadline) {
		// A server that was just started does not answer at once; that is not the answer being waited for.
		if b, err := s.exec(context.Background(), sql+" FORMAT TabSeparatedRaw", nil); err == nil {
			if got = strings.TrimSpace(string(b)); got == want {
				return
			}
		} else {
			got = err.Error()
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s at %s: got %s, want %s", sql, s.endpoint, got, want)
}

func TestTheLocalStoresOfThreeMachinesBecomeOneReplicatedStore(t *testing.T) {
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a, b, c := stores[0], stores[1], stores[2]
	for _, s := range []*ClickHouseStore{a, b} {
		if err := s.createTables(ctx, false); err != nil {
			t.Fatalf("create the 0.4.3 local tables: %v", err)
		}
	}
	shared := liveRecords("access", "replayed", 10)
	if err := a.IngestBatch(ctx, append(liveRecords("access", "a", 200), shared...)); err != nil {
		t.Fatal(err)
	}
	if err := b.IngestBatch(ctx, append(liveRecords("audit", "b", 100), shared...)); err != nil {
		t.Fatal(err)
	}
	lock := mutexLock()
	q := "SELECT count() FROM dsse." + a.table

	state, err := a.EnsureReplicated(ctx, lock)
	if err != nil || state.Mode != "replicated" || state.Moving {
		t.Fatalf("first machine: %+v %v", state, err)
	}
	if got := liveCount(t, a, q); got != "210" {
		t.Fatalf("first machine holds %s records after moving, want 210", got)
	}
	if state, err = b.EnsureReplicated(ctx, lock); err != nil || state.Mode != "replicated" {
		t.Fatalf("second machine: %+v %v", state, err)
	}
	// 200 + 100 + the 10 that reached both, once.
	waitForCount(t, a, q, "310")
	waitForCount(t, b, q, "310")
	if state, err = c.EnsureReplicated(ctx, lock); err != nil || state.Mode != "replicated" {
		t.Fatalf("third machine: %+v %v", state, err)
	}
	waitForCount(t, c, q, "310")
	for _, s := range stores {
		waitForCount(t, s, "SELECT count() FROM (SELECT stream, event_id FROM dsse."+s.table+" GROUP BY stream, event_id HAVING count() > 1)", "0")
		waitForCount(t, s, "SELECT sum(events) FROM dsse."+s.rollupName(), "310")
		if left := liveCount(t, s, "SELECT count() FROM system.tables WHERE database='dsse' AND name LIKE '"+s.table+"%"+beforeReplication+"'"); left != "0" {
			t.Fatalf("%s still holds %s table(s) from before replication", s.endpoint, left)
		}
	}
	// Running again changes nothing.
	if state, err = a.EnsureReplicated(ctx, lock); err != nil || state.Mode != "replicated" || len(state.Replicas) != 2 {
		t.Fatalf("again: %+v %v", state, err)
	}
	for _, r := range state.Replicas {
		if r.ActiveReplicas != 3 || r.TotalReplicas != 3 || r.ReadOnly {
			t.Fatalf("replica row %+v, want 3 of 3 active and writable", r)
		}
	}
	// A record written to one machine is read on another.
	if err := c.IngestBatch(ctx, liveRecords("access", "after", 5)); err != nil {
		t.Fatal(err)
	}
	waitForCount(t, a, q, "315")
}

func TestAMoveThatStoppedAfterTheRenameFinishes(t *testing.T) {
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a := stores[0]
	if err := a.createTables(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := a.IngestBatch(ctx, liveRecords("access", "x", 50)); err != nil {
		t.Fatal(err)
	}
	// What a control plane leaves when it stops between the rename and the first copy.
	db := a.database
	for _, sql := range []string{
		"DROP VIEW " + db + "." + a.rollupViewName(),
		"RENAME TABLE " + db + "." + a.table + " TO " + db + "." + a.table + beforeReplication,
	} {
		if _, err := a.exec(ctx, sql, nil); err != nil {
			t.Fatal(err)
		}
	}
	state, err := a.EnsureReplicated(ctx, nil)
	if err != nil || state.Mode != "replicated" || state.Moving {
		t.Fatalf("resume: %+v %v", state, err)
	}
	if got := liveCount(t, a, "SELECT count() FROM dsse."+a.table); got != "50" {
		t.Fatalf("got %s, want 50", got)
	}
	if got := liveCount(t, a, "SELECT sum(events) FROM dsse."+a.rollupName()); got != "50" {
		t.Fatalf("rollup %s, want 50", got)
	}
}

func TestARetentionDeletionWithAMachineAwayIsAcceptedAndReachesItLater(t *testing.T) {
	stop, start := os.Getenv("CLICKHOUSE_REPLICATION_TEST_STOP"), os.Getenv("CLICKHOUSE_REPLICATION_TEST_START")
	if stop == "" || start == "" {
		t.Skip("CLICKHOUSE_REPLICATION_TEST_STOP/START not set (commands that stop and start the third server)")
	}
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a, b, c := stores[0], stores[1], stores[2]
	for _, s := range stores {
		if state, err := s.EnsureReplicated(ctx, nil); err != nil || state.Mode != "replicated" {
			t.Fatalf("%+v %v", state, err)
		}
	}
	if err := a.IngestBatch(ctx, liveRecords("access", "r", 20)); err != nil {
		t.Fatal(err)
	}
	q := "SELECT count() FROM dsse." + a.table
	waitForCount(t, c, q, "20")
	b2, err := a.exec(ctx, "SELECT toString(retention_id) FROM dsse."+a.table+" ORDER BY ts LIMIT 5 FORMAT TabSeparatedRaw", nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := strings.Fields(string(b2))
	run := func(cmd string) {
		if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", cmd, err, out)
		}
	}
	run(stop)
	defer run(start)
	if err := a.DeleteRetentionBatch(ctx, "tenant_live", "access", ids); err != nil {
		t.Fatalf("a retention deletion with one machine away was refused: %v", err)
	}
	waitForCount(t, b, q, "15")
	run(start)
	waitForCount(t, c, q, "15")
}

// The first machine of a deployment starts before the others exist. Its Keeper has no majority, so the
// control plane keeps records in a local table; when the other members start, the same step moves them in.
// CLICKHOUSE_REPLICATION_TEST_START_OTHERS starts the second and third machines.
func TestTheFirstMachineKeepsRecordsLocallyUntilAMajorityRuns(t *testing.T) {
	startOthers := os.Getenv("CLICKHOUSE_REPLICATION_TEST_START_OTHERS")
	if startOthers == "" {
		t.Skip("CLICKHOUSE_REPLICATION_TEST_START_OTHERS not set (a command that starts the second and third machines)")
	}
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a := stores[0]
	state, err := a.EnsureReplicated(ctx, nil)
	if err != nil || state.Mode != "local" || state.Waiting != "keeper_unavailable" {
		t.Fatalf("alone: %+v %v, want a local store waiting for its Keeper", state, err)
	}
	if err := a.IngestBatch(ctx, liveRecords("access", "early", 40)); err != nil {
		t.Fatalf("a record written while the first machine is alone was refused: %v", err)
	}
	if out, err := exec.Command("sh", "-c", startOthers).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", startOthers, err, out)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		state, err = a.EnsureReplicated(ctx, nil)
		if err == nil && state.Mode == "replicated" && !state.Moving {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("still %+v %v two minutes after the other machines started", state, err)
		}
		time.Sleep(2 * time.Second)
	}
	for _, s := range stores[1:] {
		deadline := time.Now().Add(time.Minute)
		for {
			st, err := s.EnsureReplicated(ctx, nil)
			if err == nil && st.Mode == "replicated" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %+v %v", s.endpoint, st, err)
			}
			time.Sleep(2 * time.Second)
		}
		waitForCount(t, s, "SELECT count() FROM dsse."+s.table, "40")
	}
}

// Review of 2026-11-16: the move compares against this machine's replica, which receives another control plane's
// copy by an asynchronous fetch. A replica still fetching copied a shared record again, and the duplicate stayed.
// Now the move waits for the replica to catch up, and while it cannot, copies nothing and is tried again.
func TestAReplicaThatHasNotFetchedTheOthersCopyDoesNotCopyASharedRecordAgain(t *testing.T) {
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a, b := stores[0], stores[1]
	saved := logStoreCatchUpLimit
	logStoreCatchUpLimit = 3 * time.Second
	t.Cleanup(func() {
		logStoreCatchUpLimit = saved
		_, _ = b.exec(context.Background(), "SYSTEM START FETCHES "+b.qualified(), nil)
	})
	for _, s := range []*ClickHouseStore{a, b} {
		if err := s.createTables(ctx, false); err != nil {
			t.Fatal(err)
		}
		if err := s.IngestBatch(ctx, liveRecords("access", "shared", 1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.IngestBatch(ctx, liveRecords("audit", "b-only", 1)); err != nil {
		t.Fatal(err)
	}
	// B stopped after creating its replicated tables, and does not fetch for now.
	db := b.database
	for _, sql := range []string{
		"DROP VIEW " + db + "." + b.rollupViewName(),
		"RENAME TABLE " + db + "." + b.table + " TO " + db + "." + b.table + beforeReplication + ", " +
			db + "." + b.rollupName() + " TO " + db + "." + b.rollupName() + beforeReplication,
	} {
		if _, err := b.exec(ctx, sql, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.createTables(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := b.exec(ctx, "SYSTEM STOP FETCHES "+b.qualified(), nil); err != nil {
		t.Fatal(err)
	}
	lock := mutexLock()
	if state, err := a.EnsureReplicated(ctx, lock); err != nil || state.Mode != "replicated" {
		t.Fatalf("A: %+v %v", state, err)
	}
	state, err := b.EnsureReplicated(ctx, lock)
	if err == nil || !state.Moving {
		t.Fatalf("B moved while its replica had not fetched A's copy: %+v %v", state, err)
	}
	if got := liveCount(t, b, "SELECT count() FROM "+b.qualified()); got != "0" {
		t.Fatalf("B copied %s record(s) before catching up", got)
	}
	if _, err := b.exec(ctx, "SYSTEM START FETCHES "+b.qualified(), nil); err != nil {
		t.Fatal(err)
	}
	if state, err = b.EnsureReplicated(ctx, lock); err != nil || state.Mode != "replicated" || state.Moving {
		t.Fatalf("B after catching up: %+v %v", state, err)
	}
	for _, s := range []*ClickHouseStore{a, b} {
		waitForCount(t, s, "SELECT count() FROM "+s.qualified(), "2")
		waitForCount(t, s, "SELECT uniqExact(stream, event_id) FROM "+s.qualified(), "2")
		waitForCount(t, s, "SELECT sum(events) FROM "+s.database+"."+s.rollupName(), "2")
	}
}

type liveRoundTrip func(*http.Request) (*http.Response, error)

func (f liveRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Review of 2026-11-16: a batch written between the new events table and its view was stored and acknowledged
// and never counted in the rollup. This store's inserts now wait for the swap. The insert below starts while
// the view is about to be created, through the same store the control plane's ingestor uses.
func TestAnInsertDuringTheSwapIsCountedInTheRollup(t *testing.T) {
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a := stores[0]
	if err := a.createTables(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := a.IngestBatch(ctx, liveRecords("access", "before", 1)); err != nil {
		t.Fatal(err)
	}
	inserted := make(chan error, 1)
	started := false
	base := a.client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	a.client.Transport = liveRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.GetBody != nil && !started {
			body, _ := r.GetBody()
			raw, _ := io.ReadAll(body)
			_ = body.Close()
			if strings.HasPrefix(string(raw), "CREATE MATERIALIZED VIEW") {
				started = true
				go func() { inserted <- a.IngestBatch(ctx, liveRecords("access", "during", 1)) }()
				time.Sleep(500 * time.Millisecond) // time enough for the insert to land, were it not held
			}
		}
		return base.RoundTrip(r)
	})
	t.Cleanup(func() { a.client.Transport = base })
	if state, err := a.EnsureReplicated(ctx, mutexLock()); err != nil || state.Mode != "replicated" {
		t.Fatalf("move: %+v %v", state, err)
	}
	if !started {
		t.Fatal("the view was not created during the move")
	}
	if err := <-inserted; err != nil {
		t.Fatalf("the insert made during the swap: %v", err)
	}
	waitForCount(t, a, "SELECT count() FROM "+a.qualified(), "2")
	waitForCount(t, a, "SELECT sum(events) FROM "+a.database+"."+a.rollupName(), "2")
}

// Re-review of 2026-11-16: the hold ended when a swap returned, whatever it returned. With the view's creation
// failing after the new events table was made, an insert through the same store was acknowledged into a table
// nothing counted, and stayed out of the rollup after the next move succeeded. Now it is refused — and kept by
// the batching ingestor — until the view is in place, including by a control plane that restarts in between.
func TestAnInsertAfterAFailedSwapWaitsForTheView(t *testing.T) {
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a := stores[0]
	if err := a.createTables(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := a.IngestBatch(ctx, liveRecords("access", "before", 1)); err != nil {
		t.Fatal(err)
	}
	failed := false
	base := a.client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	a.client.Transport = liveRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.GetBody != nil && !failed {
			body, _ := r.GetBody()
			raw, _ := io.ReadAll(body)
			_ = body.Close()
			if strings.HasPrefix(string(raw), "CREATE MATERIALIZED VIEW") {
				failed = true
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable",
					Body: io.NopCloser(strings.NewReader("view creation failed for the test")), Header: http.Header{}, Request: r}, nil
			}
		}
		return base.RoundTrip(r)
	})
	t.Cleanup(func() { a.client.Transport = base })
	if state, err := a.EnsureReplicated(ctx, mutexLock()); err == nil || !failed {
		t.Fatalf("the move with a failing view: %+v %v (view failed: %v)", state, err, failed)
	}
	during := liveRecords("access", "during", 1)
	if err := a.IngestBatch(ctx, during); !errors.Is(err, ErrLogStoreIncomplete) {
		t.Fatalf("an insert after the failed swap returned %v, want it refused until the view exists", err)
	}
	// A control plane restarted now finds the events table without its view before its first insert.
	restarted := NewClickHouseStore(a.endpoint, a.user, a.password, a.database, a.table)
	if err := restarted.CheckInsertTarget(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restarted.IngestBatch(ctx, during); !errors.Is(err, ErrLogStoreIncomplete) {
		t.Fatalf("a restarted store took an insert into a table without its view: %v", err)
	}
	if state, err := a.EnsureReplicated(ctx, mutexLock()); err != nil || state.Mode != "replicated" || state.Moving {
		t.Fatalf("the next move: %+v %v", state, err)
	}
	// What the ingestor kept is written now.
	if err := a.IngestBatch(ctx, during); err != nil {
		t.Fatal(err)
	}
	waitForCount(t, a, "SELECT count() FROM "+a.qualified(), "2")
	waitForCount(t, a, "SELECT sum(events) FROM "+a.database+"."+a.rollupName(), "2")
}

// Third review of 2026-11-16: a store that had not yet read its tables started as complete. A control plane
// restarted after a failed swap, whose first reads of the tables failed too, inserted into the events table
// without its view. A store now inserts only once it has seen its tables.
func TestARestartedStoreThatCannotReadItsTablesDoesNotInsert(t *testing.T) {
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a := stores[0]
	if err := a.createTables(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := a.IngestBatch(ctx, liveRecords("access", "before", 1)); err != nil {
		t.Fatal(err)
	}
	failing := func(prefix string, times int, next http.RoundTripper) http.RoundTripper {
		return liveRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.GetBody != nil && times > 0 {
				body, _ := r.GetBody()
				raw, _ := io.ReadAll(body)
				_ = body.Close()
				if strings.HasPrefix(string(raw), prefix) {
					times--
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable",
						Body: io.NopCloser(strings.NewReader("failed for the test")), Header: http.Header{}, Request: r}, nil
				}
			}
			return next.RoundTrip(r)
		})
	}
	a.client.Transport = failing("CREATE MATERIALIZED VIEW", 1, http.DefaultTransport)
	if _, err := a.EnsureReplicated(ctx, mutexLock()); err == nil {
		t.Fatal("the move with a failing view succeeded")
	}
	// The control plane restarts: a new store, whose reads of the table list fail three times — at start-up,
	// at the first step of the move, and at the first insert.
	b := NewClickHouseStore(a.endpoint, a.user, a.password, a.database, a.table)
	b.client.Transport = failing("SELECT name, engine FROM system.tables", 3, http.DefaultTransport)
	if err := b.CheckInsertTarget(ctx); err == nil {
		t.Fatal("the start-up read was to fail")
	}
	if _, err := b.EnsureReplicated(ctx, mutexLock()); err == nil {
		t.Fatal("the first step was to fail")
	}
	during := liveRecords("access", "during", 1)
	if err := b.IngestBatch(ctx, during); !errors.Is(err, ErrLogStoreIncomplete) {
		t.Fatalf("a store that has not read its tables inserted: %v", err)
	}
	// The fourth read succeeds and finds no view: still refused.
	if err := b.IngestBatch(ctx, during); !errors.Is(err, ErrLogStoreIncomplete) {
		t.Fatalf("a store that read a table set without its view inserted: %v", err)
	}
	if state, err := b.EnsureReplicated(ctx, mutexLock()); err != nil || state.Mode != "replicated" {
		t.Fatalf("the move: %+v %v", state, err)
	}
	if err := b.IngestBatch(ctx, during); err != nil {
		t.Fatal(err)
	}
	waitForCount(t, b, "SELECT count() FROM "+b.qualified(), "2")
	waitForCount(t, b, "SELECT sum(events) FROM "+b.database+"."+b.rollupName(), "2")
}

// Fourth review of 2026-11-16: an insert's own first look at the tables could be overtaken by a move. The look
// read a complete local table set, the move then swapped the tables and failed at the view, and the old answer
// marked the store complete: the insert landed in the new events table without its view. The answer to the
// insert's look is held here for as long as the move can make progress.
func TestAnInsertsFirstLookAtTheTablesIsNotOvertakenByAMove(t *testing.T) {
	stores := liveReplicationStores(t)
	ctx := context.Background()
	a := stores[0]
	if err := a.createTables(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := a.IngestBatch(ctx, liveRecords("access", "before", 1)); err != nil {
		t.Fatal(err)
	}
	b := NewClickHouseStore(a.endpoint, a.user, a.password, a.database, a.table)
	var mu sync.Mutex
	looks, viewFailed := 0, false
	held, release := make(chan struct{}), make(chan struct{})
	b.client.Transport = liveRoundTrip(func(r *http.Request) (*http.Response, error) {
		var raw []byte
		if r.GetBody != nil {
			body, _ := r.GetBody()
			raw, _ = io.ReadAll(body)
			_ = body.Close()
		}
		unavailable := func() (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable",
				Body: io.NopCloser(strings.NewReader("failed for the test")), Header: http.Header{}, Request: r}, nil
		}
		switch {
		case strings.HasPrefix(string(raw), "SELECT name, engine FROM system.tables"):
			mu.Lock()
			looks++
			n := looks
			mu.Unlock()
			if n == 1 {
				return unavailable() // the look at start-up
			}
			if n == 2 { // the insert's own look: answered by the server now, delivered late
				resp, err := http.DefaultTransport.RoundTrip(r)
				close(held)
				<-release
				return resp, err
			}
		case strings.HasPrefix(string(raw), "CREATE MATERIALIZED VIEW"):
			mu.Lock()
			first := !viewFailed
			viewFailed = true
			mu.Unlock()
			if first {
				return unavailable()
			}
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	if err := b.CheckInsertTarget(ctx); err == nil {
		t.Fatal("the look at start-up was to fail")
	}
	during := liveRecords("access", "during", 1)
	inserted := make(chan error, 1)
	go func() { inserted <- b.IngestBatch(ctx, during) }()
	<-held
	moved := make(chan error, 1)
	go func() { _, err := b.EnsureReplicated(ctx, mutexLock()); moved <- err }()
	// The move runs to its failed view if nothing stops it; where the look excludes it, it waits here.
	var moveErr error
	moveDone := false
	select {
	case moveErr = <-moved:
		moveDone = true
	case <-time.After(3 * time.Second):
	}
	close(release)
	insertErr := <-inserted
	if !moveDone {
		moveErr = <-moved
	}
	if moveErr == nil {
		t.Fatal("the move with a failing view succeeded")
	}
	if state, err := b.EnsureReplicated(ctx, mutexLock()); err != nil || state.Mode != "replicated" || state.Moving {
		t.Fatalf("the next move: %+v %v", state, err)
	}
	if insertErr != nil {
		if !errors.Is(insertErr, ErrLogStoreIncomplete) {
			t.Fatal(insertErr)
		}
		if err := b.IngestBatch(ctx, during); err != nil { // what the ingestor kept
			t.Fatal(err)
		}
	}
	waitForCount(t, b, "SELECT count() FROM "+b.qualified(), "2")
	waitForCount(t, b, "SELECT sum(events) FROM "+b.database+"."+b.rollupName(), "2")
}
