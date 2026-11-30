package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// Seventeenth review of 2026-11-20, P1 and P2, on a real PostgreSQL: a deletion re-sent — its answer lost — moved
// the recorded time of the deletion, and the record was rounded to the second. The first instant stands, to the
// microsecond, and a deletion of the organization made again is a new record.
func TestADeletionIsRecordedOnceToTheMicrosecondOnPostgres(t *testing.T) {
	db := stateRowTablesForTest(t)
	ctx := context.Background()
	store, err := setupPostgresAdminTenantModelStore(ctx, postgresAdminAuthStore{DB: db}, filepath.Join("..", "..", "migrations"), true,
		model.PolicyBundle{TenantID: "tenant_lab_001", ID: "bundle_lab", Version: "v1"}, "", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "deleted-once-org"
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM admin_tenant_model_deletions WHERE tenant_id = $1`, tenant) })
	deletedIncarnation := ""
	deletionOf := func() string {
		t.Helper()
		deletions, err := store.DeletedTenantsChecked(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range deletions {
			if d.TenantID == tenant {
				deletedIncarnation = d.Incarnation
				return d.DeletedAt
			}
		}
		return ""
	}
	made, err := store.Put(ctx, adminTenantModel{TenantID: tenant, Status: "active"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	first := deletionOf()
	if first == "" || !strings.Contains(first, ".") {
		t.Fatalf("the deletion was not recorded to the microsecond: %q", first)
	}
	time.Sleep(20 * time.Millisecond)
	if err := store.Delete(ctx, tenant); err != nil { // re-sent
		t.Fatal(err)
	}
	if again := deletionOf(); again != first || deletedIncarnation != made.Incarnation || made.Incarnation == "" {
		t.Fatalf("a deletion re-sent moved its record, or it does not name what it deleted: %q, then %q; %q of %q",
			first, again, deletedIncarnation, made.Incarnation)
	}
	// Made again — once its erasure is ordered (final re-review of 2026-11-20) — and deleted again: a new deletion,
	// of a new incarnation (eighteenth review of 2026-11-20).
	if err := store.OrderPurge(tenant, made.Incarnation, time.Now()); err != nil {
		t.Fatal(err)
	}
	remade, err := store.Put(ctx, adminTenantModel{TenantID: tenant, Status: "active"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if deletionOf() != "" {
		t.Fatal("the organization made again still carries its deletion")
	}
	if err := store.Delete(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if second := deletionOf(); second == "" || second == first || deletedIncarnation != remade.Incarnation || remade.Incarnation == made.Incarnation {
		t.Fatalf("the deletion of the organization made again is not a new one: %q, %q; %q of %q", first, second,
			deletedIncarnation, remade.Incarnation)
	}
}
