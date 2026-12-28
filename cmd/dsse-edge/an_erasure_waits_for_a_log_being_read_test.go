package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/logs"
)

// The erasure of an organization's logs is not reported while one of them, opened before it was removed, is still
// being read: also when the log was never written by this process, which then holds no handle of its own to it.
func TestAnErasureWaitsForALogBeingRead(t *testing.T) {
	for _, written := range []bool{true, false} {
		dir := t.TempDir()
		w, err := logs.NewWriter(dir)
		if err != nil {
			t.Fatal(err)
		}
		w.SetTenantPartitionedFiles("access.log.jsonl")
		const held = 150000
		partition := filepath.Join(dir, "tenants", logs.SafeTenantSegment("t"))
		if err := os.MkdirAll(partition, 0o755); err != nil {
			t.Fatal(err)
		}
		row := `{"tenant_id":"t","x":"` + strings.Repeat("a", 300) + `","m":{"a":1,"b":[1,2,3]}}` + "\n"
		if err := os.WriteFile(filepath.Join(partition, "access.log.jsonl"), []byte(strings.Repeat(row, held)), 0o600); err != nil {
			t.Fatal(err)
		}
		more := 0
		if written {
			more = 1
			if err := w.Append("access.log.jsonl", map[string]any{"tenant_id": "t"}); err != nil {
				t.Fatal(err)
			}
		}
		var ended time.Time
		read := make(chan int, 1)
		go func() {
			rows, err := w.ReadJSONLTenant("t", "access.log.jsonl")
			ended = time.Now()
			if err != nil {
				t.Error(err)
			}
			read <- len(rows)
		}()
		time.Sleep(30 * time.Millisecond) // the read is under way
		select {
		case <-read:
			t.Skip("the read ended before the erasure began")
		default:
		}
		files, err := purgeTenantLogDirectoryWithHold(context.Background(), w, "t", nil)
		erased := time.Now()
		if err != nil || files != 1 {
			t.Fatalf("erased %d file(s): %v", files, err)
		}
		if n := <-read; n != held+more {
			t.Errorf("written=%v: the read that was under way gave %d rows, want %d", written, n, held+more)
		}
		if erased.Before(ended.Add(-20 * time.Millisecond)) {
			t.Errorf("written=%v: reported erased %v before the read ended", written, ended.Sub(erased))
		}
		if rows, err := w.ReadJSONLTenant("t", "access.log.jsonl"); err != nil || len(rows) != 0 {
			t.Errorf("written=%v: %d rows after the erasure: %v", written, len(rows), err)
		}
		_ = w.Close()
	}
}

// An erasure that ran out of time waiting for a read is not reported complete to the control plane by the count that
// follows it. Once the read has ended, the next count is, without another erasure.
func TestTheFleetIsNotToldOfAnErasureWhileALogIsStillRead(t *testing.T) {
	dir := t.TempDir()
	w, err := logs.NewWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.SetTenantPartitionedFiles("access.log.jsonl")
	partition := filepath.Join(dir, "tenants", logs.SafeTenantSegment("t"))
	if err := os.MkdirAll(partition, 0o755); err != nil {
		t.Fatal(err)
	}
	row := `{"tenant_id":"t","x":"` + strings.Repeat("a", 300) + `","m":{"a":1,"b":[1,2,3]}}` + "\n"
	if err := os.WriteFile(filepath.Join(partition, "access.log.jsonl"), []byte(strings.Repeat(row, 300000)), 0o600); err != nil {
		t.Fatal(err)
	}
	fleet := newFleetConfigStatusStore(time.Second)
	told := func() (reported fleetTenantErasure, complete bool) {
		reported = answerForAnErasureOrder(context.Background(), configApplyTargets{nodeName: "edge", logWriter: w, erasureOrders: &tenantErasureOrders{}}, "t")
		if err := fleet.Record(fleetConfigReport{RegionID: "r", ClusterID: "c", NodeID: "edge", Erasures: []fleetTenantErasure{reported}}, time.Now()); err != nil {
			t.Fatal(err)
		}
		_, complete = fleet.TenantErasure("t", time.Now())
		return reported, complete
	}
	read := make(chan struct{})
	go func() { defer close(read); _, _ = w.ReadJSONLTenant("t", "access.log.jsonl") }()
	time.Sleep(30 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_, err = purgeTenantLogDirectoryWithHold(ctx, w, "t", nil)
	during, complete := told()
	select {
	case <-read:
		t.Skip("the read ended before it could be asked about")
	default:
	}
	if err == nil || during.Clean || during.Remaining != 0 || complete {
		t.Errorf("while the log is read: erasure %v, reported %+v, complete %v", err, during, complete)
	}
	<-read
	// The erasure that stopped being waited for passes the reader's gate once more on its way out, so the very next
	// count may still find it taken. A node counts at every report.
	after, complete := told()
	for end := time.Now().Add(10 * time.Second); !complete && time.Now().Before(end); after, complete = told() {
		time.Sleep(20 * time.Millisecond)
	}
	if !after.Clean || !complete {
		t.Errorf("after it: reported %+v, complete %v", after, complete)
	}
}
