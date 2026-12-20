package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// On a real PostgreSQL: the operator's deletion keeps the name the organization had, a deletion that is not the
// operator's records none, the deleted organization is listed by that name, and the order to erase the lifetime
// removes the name in the same commit. A name the file registry kept is carried by an import.
func TestADeletedOrganizationIsListedByItsNameOnPostgres(t *testing.T) {
	ctx := context.Background()
	const named, applied, carried = "deleted-name-org", "deleted-name-applied", "deleted-name-carried"
	dir := t.TempDir()
	source := filepath.Join(dir, "tenant_models.json")
	raw, err := json.Marshal(adminTenantModelSnapshot{
		Tenants:             map[string]adminTenantModel{},
		Deleted:             map[string]string{carried: "2026-11-02T03:04:05Z"},
		DeletedIncarnations: map[string]string{carried: "carried-lifetime"},
		DeletedNames:        map[string]string{carried: "Carried Co"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store := tenantRegistryOnPostgresForTest(t, ctx, "", named, applied, carried)
	if err := store.importFromFileSnapshot(ctx, source); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	made, err := store.Put(ctx, adminTenantModel{TenantID: named, DisplayName: "Northwind Traders", Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, adminTenantModel{TenantID: applied, DisplayName: "Applied Elsewhere", Status: "active"}, now); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteTheIncarnation(ctx, named, made.Incarnation); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, applied); err != nil {
		t.Fatal(err)
	}
	names, err := store.DeletedTenantNamesChecked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if names[named] != "Northwind Traders" || names[carried] != "Carried Co" {
		t.Fatalf("the deleted organizations' names were not kept: %v", names)
	}
	if _, kept := names[applied]; kept {
		t.Fatalf("a deletion that is not the operator's recorded a name: %v", names)
	}
	listed, err := listDeletedOrganizations(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range listed {
		if row.TenantID == named {
			found = row.DisplayName == "Northwind Traders" && row.Incarnation == made.Incarnation && !row.ErasureOrdered
		}
	}
	if !found {
		t.Fatalf("the deleted organization is not listed by its name: %+v", listed)
	}

	if err := store.OrderPurge(named, made.Incarnation, now); err != nil {
		t.Fatal(err)
	}
	if n := countOf(t, store.db, `SELECT count(*) FROM admin_tenant_model_deletions WHERE tenant_id = $1 AND display_name IS NOT NULL`, named); n != 0 {
		t.Fatal("the name outlived the order to erase the organization")
	}
	listed, err = listDeletedOrganizations(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range listed {
		if row.TenantID == named && (!row.ErasureOrdered || row.ErasureOrderedAt == "" || row.DisplayName != "") {
			t.Fatalf("after the order the organization is listed as %+v", row)
		}
	}
	// An order of another lifetime leaves the name.
	if err := store.OrderPurge(carried, "another-lifetime", now); err != nil {
		t.Fatal(err)
	}
	if names, _ := store.DeletedTenantNamesChecked(ctx); names[carried] != "Carried Co" {
		t.Fatalf("an order of another lifetime removed the name: %v", names)
	}
}
