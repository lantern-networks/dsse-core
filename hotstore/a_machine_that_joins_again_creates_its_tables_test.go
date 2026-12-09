package hotstore

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeKeeperClickHouse answers the queries of the move to replicated tables on a machine that holds no table, whose
// replica name the Keeper still holds (left says so) and either is or is not active.
func fakeKeeperClickHouse(t *testing.T, left, active bool, queries *[]string) *ClickHouseStore {
	t.Helper()
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		mu.Lock()
		*queries = append(*queries, sql)
		mu.Unlock()
		yes := func(b bool) string {
			if b {
				return "1"
			}
			return "0"
		}
		switch {
		case strings.Contains(sql, "SELECT name, engine FROM system.tables"):
			fmt.Fprint(w, "") // this machine holds no table
		case strings.Contains(sql, "FROM system.tables WHERE database = {db:String} AND name = {t:String}"):
			fmt.Fprint(w, "0")
		case strings.Contains(sql, "getMacro('replica')"):
			fmt.Fprint(w, "dsse-store-region-c\n")
		case strings.Contains(sql, "name = 'is_active'"):
			fmt.Fprint(w, yes(active))
		case strings.Contains(sql, "system.zookeeper WHERE path = {p:String} AND name = {n:String}"):
			fmt.Fprint(w, yes(left))
		case strings.Contains(sql, "system.zookeeper WHERE path = '/'"):
			fmt.Fprint(w, "3") // the Keeper is usable
		case strings.Contains(sql, "FROM system.replicas"):
			fmt.Fprint(w, "")
		default:
			fmt.Fprint(w, "")
		}
	}))
	t.Cleanup(srv.Close)
	return NewClickHouseStore(srv.URL, "", "", "dsse", "events")
}

func indexOf(queries []string, part string) int {
	for i, q := range queries {
		if strings.Contains(q, part) {
			return i
		}
	}
	return -1
}

// 2026-12-05: a machine emptied and joined again was refused its tables with REPLICA_ALREADY_EXISTS every minute,
// because the Keeper still held the replica its first attempt made. The replica named for this machine, of a table
// this machine does not have, is cleared before the table is made.
func TestAMachineThatJoinsAgainClearsTheReplicaItLeftBehind(t *testing.T) {
	var queries []string
	s := fakeKeeperClickHouse(t, true, false, &queries)
	if _, err := s.EnsureReplicated(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"events", "events_rollup_5m"} {
		drop := indexOf(queries, "SYSTEM DROP REPLICA 'dsse-store-region-c' FROM ZKPATH '/clickhouse/tables/dsse/"+table+"'")
		create := indexOf(queries, "CREATE TABLE IF NOT EXISTS dsse."+table+" ")
		if drop < 0 || create < 0 || drop > create {
			t.Fatalf("%s: the replica left behind was not cleared before the table was made (drop %d, create %d)",
				table, drop, create)
		}
	}
}

// Not when the replica is active: that is another running server using this name, and its copy stays.
func TestAnActiveReplicaOfTheSameNameIsNotCleared(t *testing.T) {
	var queries []string
	s := fakeKeeperClickHouse(t, true, true, &queries)
	state, err := s.EnsureReplicated(context.Background(), nil)
	if err == nil || !strings.Contains(state.LastError+err.Error(), "same replica name") {
		t.Fatalf("an active replica of this machine's name went unremarked: %v %+v", err, state)
	}
	if indexOf(queries, "SYSTEM DROP REPLICA") >= 0 {
		t.Fatal("an active replica was removed")
	}
	if indexOf(queries, "ReplicatedMergeTree") >= 0 {
		t.Fatal("a replicated table was made over another server's replica")
	}
}

// And nothing is cleared when nothing was left.
func TestNothingIsClearedWhenNoReplicaWasLeft(t *testing.T) {
	var queries []string
	s := fakeKeeperClickHouse(t, false, false, &queries)
	if _, err := s.EnsureReplicated(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if indexOf(queries, "SYSTEM DROP REPLICA") >= 0 {
		t.Fatal("a replica was removed that nothing left")
	}
	if indexOf(queries, "CREATE TABLE IF NOT EXISTS dsse.events ") < 0 {
		t.Fatal("the table was not made")
	}
}
