package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policyrule"
)

type purgeHoldInterleave struct {
	raw       []byte
	afterSave func()
}

func (p *purgeHoldInterleave) Load() ([]byte, error) { return p.raw, nil }
func (p *purgeHoldInterleave) Save(b []byte) error {
	p.raw = append([]byte(nil), b...)
	if p.afterSave != nil {
		f := p.afterSave
		p.afterSave = nil
		f()
	}
	return nil
}

func TestPostgresTenantPurgeRefusesHoldDuringEarlierStore(t *testing.T) {
	hp, _, _ := blobWriterPostgresFixture(t)
	hp.key = "legal_hold"
	if err := hp.Save([]byte(`[]`)); err != nil {
		t.Fatal(err)
	}
	holds, peer := newLegalHoldStore(hp), newLegalHoldStore(hp)
	for _, table := range []string{"hot_events", "admin_audit_outbox", "domain_event_outbox", "admin_tenant_model_deletions", "admin_tenant_model_purge_orders"} {
		if _, err := hp.db.Exec("CREATE TABLE " + table + "(tenant_id text); INSERT INTO " + table + " VALUES('target'),('peer')"); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	writer, err := logs.NewWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	logpath := filepath.Join(dir, "tenants", logs.SafeTenantSegment("target"), "audit.log.jsonl")
	if err := os.MkdirAll(filepath.Dir(logpath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logpath, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := &purgeHoldInterleave{}
	rules := policyrule.NewStore()
	if err := rules.SetPersister(p); err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Upsert(policyrule.Rule{ID: "rule", TenantID: "target", Plane: policyrule.PlaneEgress, Priority: 100, Source: []string{"*"}, Destination: []string{"*"}, ServiceID: "builtin-svc-https", Action: policyrule.Action{Access: "deny", Inspection: "inspect"}, Status: "active"}); err != nil {
		t.Fatal(err)
	}
	// A hold requested after erasure starts must be rejected. A success here
	// would promise preservation after earlier stores were already erased.
	p.afterSave = func() {
		if err := peer.Set("target", "review", "", true, time.Now()); err == nil {
			t.Error("hold accepted while multi-store erasure was in progress")
		}
		if err := peer.Set("other", "review", "", true, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	result := purgeAdminTenantData(context.Background(), "test", "target", hp.db, writer, nil, nil, rules, nil, "", nil, nil, adminTenantExtraStores{}, holds, time.Now())
	if len(result.Failures) != 0 {
		t.Fatalf("purge failures: %v", result.Failures)
	}
	if _, err := os.Stat(logpath); !os.IsNotExist(err) {
		t.Error("file was not erased", err)
	}
	for _, table := range []string{"hot_events", "admin_audit_outbox", "domain_event_outbox", "admin_tenant_model_deletions", "admin_tenant_model_purge_orders"} {
		// The deletion and the order are kept after the erasure: they tell the nodes that have not applied it
		// (nineteenth review of 2026-11-20).
		erased := 0
		if tenantModelFleetCarryingTable(table) {
			erased = 1
		}
		for tenant, want := range map[string]int{"target": erased, "peer": 1} {
			var n int
			if err := hp.db.QueryRow("SELECT count(*) FROM "+table+" WHERE tenant_id=$1", tenant).Scan(&n); err != nil || n != want {
				t.Errorf("%s/%s count=%d want=%d err=%v", table, tenant, n, want, err)
			}
		}
	}
	if !newLegalHoldStore(hp).IsHeld("other") {
		t.Fatal("peer hold lost")
	}
	if err := peer.Set("target", "review", "", true, time.Now()); err != nil {
		t.Fatal("completed erasure still blocks hold", err)
	}
}

func TestPostgresPurgeHoldGuardKeepsWriterOutsideDeletion(t *testing.T) {
	hp, a, b := blobWriterPostgresFixture(t)
	hp.key = "legal_hold"
	if err := hp.Save([]byte(`[]`)); err != nil {
		t.Fatal(err)
	}
	holds := newLegalHoldStore(hp)
	ctx := retentionWriteContext(context.Background())
	tx, finish, err := beginTenantPurgeHoldGuard(ctx, holds, hp.db, "target")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { finish() }()
	// A different SQL connection bypasses the process elector mutex, proving
	// the authoritative row lock (not only the Go mutex) excludes the writer.
	waitCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, err = hp.db.ExecContext(waitCtx, `UPDATE cp_state_blobs SET payload=$1 WHERE store_key=$2`, []byte(`[{"tenant_id":"target"}]`), hp.key)
	cancel()
	if err == nil {
		t.Fatal("hold writer passed an active deletion guard")
	}
	if tx == nil {
		t.Fatal("same-pool deletion must share policy transaction")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	finish()
	finish = func() {}
	if err := newLegalHoldStore(hp).Set("target", "peer", "", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, release, err := beginTenantPurgeHoldGuard(retentionWriteContext(context.Background()), holds, hp.db, "target"); err == nil {
		release()
		t.Fatal("committed hold bypassed")
	}
	if err := newLegalHoldStore(hp).Set("target", "peer", "", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	old := captureCPWriteLease(context.Background())
	a.release()
	b.tick()
	b.release()
	a.tick()
	if _, release, err := beginTenantPurgeHoldGuard(old, holds, hp.db, "target"); err == nil {
		release()
		t.Fatal("old term admitted")
	}
}

func TestPurgeLocalHoldGuardKeepsFailedProtectionAndCancellation(t *testing.T) {
	p := &holdOutcomePersister{}
	holds := newLegalHoldStore(p)
	p.fail = true
	if holds.Set("target", "review", "", true, time.Now()) == nil {
		t.Fatal("expected refusal")
	}
	if _, done, err := beginTenantPurgeHoldGuard(context.Background(), holds, nil, "target"); err == nil {
		done()
		t.Fatal("pending hold ignored")
	}
	p.fail = false
	if err := holds.Set("target", "review", "", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, done, err := beginTenantPurgeHoldGuard(ctx, holds, nil, "target"); err == nil {
		done()
		t.Fatal("cancelled deletion allowed")
	}
	_, done, err := beginTenantPurgeHoldGuard(context.Background(), holds, nil, "target")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan error, 1)
	go func() { ch <- holds.Set("target", "review", "", true, time.Now()) }()
	select {
	case <-ch:
		done()
		t.Fatal("local hold writer passed deletion guard")
	case <-time.After(30 * time.Millisecond):
	}
	done()
	select {
	case err := <-ch:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("writer did not resume")
	}
}
