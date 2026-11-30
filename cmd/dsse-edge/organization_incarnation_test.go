package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// Eighteenth review of 2026-11-20: each lifetime of an organization has a name of its own (organization_incarnation.go).
// On the file registry: made where the organization is made, kept by every change, never taken from a request, kept
// with the record of its deletion, new when the organization is made again, none for a deletion of an organization
// the registry held no record of, carried as it is where the authoring registry sent it, and given to an
// organization made before incarnations existed when the store is opened.
func TestAnOrganizationsLifetimeHasANameOfItsOwn(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "tenant_models.json")
	store, err := openAdminTenantModelStore(model.PolicyBundle{}, time.Now().UTC(), path, "")
	if err != nil {
		t.Fatal(err)
	}
	made, err := store.Put(ctx, adminTenantModel{TenantID: "org", Status: "active", Incarnation: "from-a-request"}, time.Now().UTC())
	if err != nil || made.Incarnation == "" || made.Incarnation == "from-a-request" {
		t.Fatalf("the organization made: %+v %v", made, err)
	}
	edited, err := store.MutateExisting(ctx, "org", time.Now().UTC(), func(m adminTenantModel) (adminTenantModel, error) {
		m.DisplayName, m.Incarnation = "Renamed", "another-from-a-request"
		return m, nil
	})
	if err != nil || edited.Incarnation != made.Incarnation {
		t.Fatalf("a change moved the incarnation: %q then %q (%v)", made.Incarnation, edited.Incarnation, err)
	}
	if l, err := store.OrganizationLifetime(ctx, "org"); err != nil || l.Incarnation != made.Incarnation || l.Deleted {
		t.Fatalf("the lifetime read: %+v %v", l, err)
	}
	if err := store.Delete(ctx, "org"); err != nil {
		t.Fatal(err)
	}
	deletionOf := func(tenant string) (tenantDeletion, bool) {
		for _, d := range store.DeletedTenants() {
			if d.TenantID == tenant {
				return d, true
			}
		}
		return tenantDeletion{}, false
	}
	if d, ok := deletionOf("org"); !ok || d.Incarnation != made.Incarnation {
		t.Fatalf("the deletion does not name what it deleted: %+v", d)
	}
	if l, _ := store.OrganizationLifetime(ctx, "org"); !l.Deleted || l.Incarnation != "" {
		t.Fatalf("a deleted organization reads as live: %+v", l)
	}
	// Kept across a restart.
	reopened, err := openAdminTenantModelStore(model.PolicyBundle{}, time.Now().UTC(), path, "")
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := func() (tenantDeletion, bool) {
		for _, d := range reopened.DeletedTenants() {
			if d.TenantID == "org" {
				return d, true
			}
		}
		return tenantDeletion{}, false
	}(); !ok || d.Incarnation != made.Incarnation {
		t.Fatalf("the deletion's incarnation was not kept across a restart: %+v", d)
	}
	// Not made again while the deleted organization's records are kept (final re-review of 2026-11-20); once its
	// erasure is ordered, made again: a new incarnation, and its deletion names it.
	if _, err := store.Put(ctx, adminTenantModel{TenantID: "org", Status: "active"}, time.Now().UTC()); !errors.Is(err, errEarlierLifetimeNotErased) {
		t.Fatalf("the id was made again while the deleted organization's records are kept: %v", err)
	}
	if err := store.OrderPurge("org", made.Incarnation, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	remade, err := store.Put(ctx, adminTenantModel{TenantID: "org", Status: "active"}, time.Now().UTC())
	if err != nil || remade.Incarnation == "" || remade.Incarnation == made.Incarnation {
		t.Fatalf("the organization made again: %q then %q (%v)", made.Incarnation, remade.Incarnation, err)
	}
	if _, ok := deletionOf("org"); ok {
		t.Fatal("the organization made again still carries its deletion")
	}
	// A deletion of an organization this registry holds no record of names none.
	if err := store.Delete(ctx, "never-held"); err != nil {
		t.Fatal(err)
	}
	if d, ok := deletionOf("never-held"); !ok || d.Incarnation != "" {
		t.Fatalf("a deletion of an organization never held names an incarnation: %+v", d)
	}
	// Written as the authoring registry sent it: kept as it is.
	carried, err := store.Put(withTheIncarnationsCarried(ctx), adminTenantModel{TenantID: "org", Status: "active", Incarnation: "the-authoritys"}, time.Now().UTC())
	if err != nil || carried.Incarnation != "the-authoritys" {
		t.Fatalf("the authoring registry's incarnation was not kept: %+v %v", carried, err)
	}
	// An organization made before incarnations existed is given one when the store is opened, and keeps it.
	legacyPath := filepath.Join(t.TempDir(), "legacy.json")
	if err := (&adminTenantModelStore{path: legacyPath}).saveCandidateLocked(adminTenantModelSnapshot{
		Tenants: map[string]adminTenantModel{"old-org": {TenantID: "old-org", DisplayName: "old-org", Status: "active"}}}); err != nil {
		t.Fatal(err)
	}
	legacy, err := openAdminTenantModelStore(model.PolicyBundle{}, time.Now().UTC(), legacyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	given, _ := legacy.OrganizationLifetime(ctx, "old-org")
	again, err := openAdminTenantModelStore(model.PolicyBundle{}, time.Now().UTC(), legacyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if kept, _ := again.OrganizationLifetime(ctx, "old-org"); given.Incarnation == "" || kept.Incarnation != given.Incarnation {
		t.Fatalf("an organization made before incarnations was not given one, or it was not kept: %q then %q", given.Incarnation, kept.Incarnation)
	}
}

// deletePathForTest is the path the Console deletes tenant through: naming the incarnation store holds for it, as the
// Console names the one it listed (eighteenth review of 2026-11-20).
func deletePathForTest(t *testing.T, store adminTenantModelRuntimeStore, tenant string) string {
	t.Helper()
	incarnation := "never-held-here"
	if reader, ok := store.(organizationLifetimeReader); ok {
		lifetime, err := reader.OrganizationLifetime(context.Background(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		if lifetime.Incarnation != "" {
			incarnation = lifetime.Incarnation
		}
	}
	return "/admin/tenants/" + url.PathEscape(tenant) + "?incarnation=" + url.QueryEscape(incarnation)
}

// erasureBodyForTest is the body of an erasure of tenant: its id retyped, and the lifetime its recorded deletion
// deleted, as an administrator reads it from the deleted organization's footprint.
func erasureBodyForTest(t *testing.T, store adminTenantModelRuntimeStore, tenant string) string {
	t.Helper()
	deleted := ""
	if held, live, _, judged, err := theLifetimeHeldHere(context.Background(), store, tenant); err != nil {
		t.Fatal(err)
	} else if judged && !live {
		deleted = held
	}
	raw, _ := json.Marshal(map[string]string{"confirm_tenant_id": tenant, "incarnation": deleted})
	return string(raw)
}

// listedIncarnationForTest is the incarnation a listing of organizations shows for tenant.
func listedIncarnationForTest(tenants []adminTenantModel, tenant string) string {
	for _, t := range tenants {
		if t.TenantID == tenant {
			return t.Incarnation
		}
	}
	return ""
}
