package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// deletedOrganizationsForTest is GET /admin/tenants/deleted as the bearer, with its status.
func deletedOrganizationsForTest(t *testing.T, handler http.Handler, bearer string) (int, string, []deletedOrganization) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/admin/tenants/deleted", nil)
	req.Header.Set("authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var body struct {
		Deleted []deletedOrganization `json:"deleted"`
	}
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v %s", err, rec.Body.String())
		}
	}
	return rec.Code, rec.Body.String(), body.Deleted
}

// The name an operator's deletion records is kept across a restart, is not recorded by a deletion applied from a
// control plane, and goes with the order to erase that lifetime — the record of the deletion outlives the erasure.
func TestADeletionKeepsTheOrganizationsNameUntilItsErasureIsOrdered(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "tenant_models.json")
	store := newDurableAdminTenantModelStore(model.PolicyBundle{}, now, path)
	made, err := store.Put(ctx, adminTenantModel{TenantID: "tenant_northwind", DisplayName: "Northwind Traders", Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := store.Put(ctx, adminTenantModel{TenantID: "tenant_applied", DisplayName: "Applied Elsewhere", Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteTheIncarnation(ctx, made.TenantID, made.Incarnation); err != nil {
		t.Fatal(err)
	}
	// The path an Edge takes when its control plane names a deletion.
	if err := store.Delete(ctx, applied.TenantID); err != nil {
		t.Fatal(err)
	}

	reopened := newDurableAdminTenantModelStore(model.PolicyBundle{}, now, path)
	names, err := reopened.DeletedTenantNamesChecked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if names[made.TenantID] != "Northwind Traders" {
		t.Fatalf("the deleted organization's name was not kept across a restart: %v", names)
	}
	if _, kept := names[applied.TenantID]; kept {
		t.Fatalf("a deletion applied from a control plane recorded a name no erasure order would ever remove: %v", names)
	}

	if err := reopened.OrderPurge(made.TenantID, made.Incarnation, now); err != nil {
		t.Fatal(err)
	}
	again := newDurableAdminTenantModelStore(model.PolicyBundle{}, now, path)
	if names, _ := again.DeletedTenantNamesChecked(ctx); names[made.TenantID] != "" {
		t.Fatalf("the name outlived the order to erase the organization: %v", names)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Northwind Traders") {
		t.Fatal("the registry's file still holds the name of an organization whose erasure is ordered")
	}
	// The order itself and the deletion stay.
	if !tenantPurgeOrderOfTheLifetimeStands(again, made.TenantID, made.Incarnation) {
		t.Fatal("removing the name lost the erasure order")
	}
	if l, _ := again.OrganizationLifetime(ctx, made.TenantID); !l.Deleted || l.DeletedIncarnation != made.Incarnation {
		t.Fatalf("removing the name lost the deletion: %+v", l)
	}
}

// Deletion and erasure are two acts: the operator lists the organizations deleted, by name, and sees which have
// their erasure ordered. A customer's administrator gets nothing about other organizations.
func TestTheDeletedOrganizationsAreListedForTheOperatorOnly(t *testing.T) {
	declareOperatorTenantForTest(t, "tenant_operator_001")
	ctx := context.Background()
	now := time.Now().UTC()
	auth := newAdminAuthStore()
	seed := func(id, tenant, bearer string) {
		roles := []string{"admin", "super_admin"}
		auth.UpsertPrincipal(adminPrincipal{ID: "adm_" + id, TenantID: tenant, Subject: "sub_" + id,
			Email: id + "@example.invalid", Roles: roles, IDPID: "keycloak_lab", Status: "active",
			CreatedAt: now.Add(-time.Hour).Format(time.RFC3339)})
		auth.UpsertAPIToken(adminAPIToken{ID: "tok_" + id, TenantID: tenant, Name: id,
			TokenHash: adminTokenHash(bearer), Roles: roles, Scopes: []string{"*"},
			CreatedByAdminPrincipalID: "adm_" + id,
			CreatedAt:                 now.Add(-time.Hour).Format(time.RFC3339),
			ExpiresAt:                 now.Add(time.Hour).Format(time.RFC3339), Status: "active"})
	}
	seed("customer", "tenant_reference_lab", "raw-customer-super-admin")
	seed("operator", "tenant_operator_001", "raw-real-operator")

	tenants := newOperatorAwareAdminTenantModelStore(model.PolicyBundle{}, now, "", "tenant_operator_001")
	if _, err := tenants.Put(ctx, adminTenantModel{TenantID: "tenant_reference_lab", DisplayName: "Reference Lab", Status: "active"}, now); err != nil {
		t.Fatal(err)
	}
	northwind, err := tenants.Put(ctx, adminTenantModel{TenantID: "tenant_northwind", DisplayName: "Northwind Traders", Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	handler := newServerWithConfig(serverConfig{
		Evaluator: testEvaluator(), AdminAuth: auth, TenantModelStore: tenants,
		OperatorTenantID: "tenant_operator_001",
	})

	// Nothing deleted yet.
	if code, body, listed := deletedOrganizationsForTest(t, handler, "raw-real-operator"); code != http.StatusOK || len(listed) != 0 {
		t.Fatalf("before any deletion: HTTP %d %s", code, body)
	}

	del := httptest.NewRequest(http.MethodDelete, "/admin/tenants/tenant_northwind?incarnation="+northwind.Incarnation, nil)
	del.Header.Set("authorization", "Bearer raw-real-operator")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, del)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: HTTP %d %s", rec.Code, rec.Body.String())
	}

	code, body, listed := deletedOrganizationsForTest(t, handler, "raw-real-operator")
	if code != http.StatusOK || len(listed) != 1 {
		t.Fatalf("the operator's list: HTTP %d %s", code, body)
	}
	got := listed[0]
	if got.TenantID != "tenant_northwind" || got.DisplayName != "Northwind Traders" || got.Incarnation != northwind.Incarnation ||
		got.ErasureOrdered || got.ErasureOrderedAt != "" || got.DeletedAt == "" {
		t.Fatalf("the deleted organization is listed as %+v", got)
	}

	// A customer's super_admin holds admin.tenant.admin; it is not the operator.
	code, body, _ = deletedOrganizationsForTest(t, handler, "raw-customer-super-admin")
	if code != http.StatusForbidden {
		t.Fatalf("a customer's administrator listed the deleted organizations: HTTP %d %s", code, body)
	}
	if strings.Contains(body, "tenant_northwind") || strings.Contains(body, "Northwind") {
		t.Fatalf("the refusal named another organization: %s", body)
	}

	if err := tenants.OrderPurge("tenant_northwind", northwind.Incarnation, now); err != nil {
		t.Fatal(err)
	}
	code, body, listed = deletedOrganizationsForTest(t, handler, "raw-real-operator")
	if code != http.StatusOK || len(listed) != 1 {
		t.Fatalf("after the order: HTTP %d %s", code, body)
	}
	if got := listed[0]; !got.ErasureOrdered || got.ErasureOrderedAt == "" || got.DisplayName != "" {
		t.Fatalf("after the erasure was ordered the organization is listed as %+v", got)
	}
}

// An organization made again under the id is live, not deleted: listing it would offer an erasure the purge refuses.
// Newest deletion first; an instant that cannot be read sorts last.
func TestAnOrganizationMadeAgainIsNotListedAsDeleted(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	t.Run("made_again_through_the_registry", func(t *testing.T) {
		store := newAdminTenantModelStore(model.PolicyBundle{}, now)
		first, err := store.Put(ctx, adminTenantModel{TenantID: "tenant_again", DisplayName: "First", Status: "active"}, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.DeleteTheIncarnation(ctx, first.TenantID, first.Incarnation); err != nil {
			t.Fatal(err)
		}
		if err := store.OrderPurge(first.TenantID, first.Incarnation, now); err != nil {
			t.Fatal(err)
		}
		second, err := store.Put(ctx, adminTenantModel{TenantID: "tenant_again", DisplayName: "Second", Status: "active"}, now)
		if err != nil {
			t.Fatal(err)
		}
		// A deletion still named when the registry's own carried write makes the organization again.
		carried, err := store.Put(ctx, adminTenantModel{TenantID: "tenant_carried", DisplayName: "Carried", Status: "active"}, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.DeleteTheIncarnation(ctx, carried.TenantID, carried.Incarnation); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Put(withTheIncarnationsCarried(ctx), adminTenantModel{TenantID: "tenant_carried", DisplayName: "Carried",
			Status: "active", Incarnation: "the-authoritys-later"}, now); err != nil {
			t.Fatal(err)
		}
		listed, err := listDeletedOrganizations(ctx, store)
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != 0 {
			t.Fatalf("an organization made again is listed as deleted: %+v", listed)
		}
		if names, _ := store.DeletedTenantNamesChecked(ctx); len(names) != 0 {
			t.Fatalf("a name outlived its tombstone: %v", names)
		}

		// The organization made again is deleted without an erasure: the first lifetime's order is not its order.
		if err := store.DeleteTheIncarnation(ctx, second.TenantID, second.Incarnation); err != nil {
			t.Fatal(err)
		}
		listed, err = listDeletedOrganizations(ctx, store)
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != 1 || listed[0].Incarnation != second.Incarnation || listed[0].DisplayName != "Second" ||
			listed[0].ErasureOrdered || listed[0].ErasureOrderedAt != "" {
			t.Fatalf("the later lifetime is listed as %+v, with the earlier lifetime's order read as its own", listed)
		}
	})
	t.Run("a_registry_holding_both", func(t *testing.T) {
		// A file written by an earlier release, or carried by an import, can hold a live record and a tombstone of
		// one id together.
		path := filepath.Join(t.TempDir(), "tenant_models.json")
		created := "2026-11-01T00:00:00Z"
		snapshot := adminTenantModelSnapshot{
			Tenants: map[string]adminTenantModel{
				"tenant_live": {TenantID: "tenant_live", DisplayName: "Live", Status: "active", Incarnation: "live-now", CreatedAt: &created, UpdatedAt: &created},
			},
			Deleted: map[string]string{
				"tenant_live":     "2026-11-05T00:00:00Z",
				"tenant_older":    "2026-11-01T00:00:00Z",
				"tenant_newer":    "2026-11-03T00:00:00.5Z",
				"tenant_unknown":  "not an instant",
				"tenant_same_a":   "2026-11-02T00:00:00Z",
				"tenant_same_b":   "2026-11-02T00:00:00Z",
				"tenant_no_names": "2026-11-04T00:00:00Z",
			},
			DeletedIncarnations: map[string]string{"tenant_live": "deleted-before", "tenant_older": "older-one"},
			DeletedNames:        map[string]string{"tenant_live": "Live Before", "tenant_older": "Older Co", "tenant_newer": "tenant_newer"},
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		store := newDurableAdminTenantModelStore(model.PolicyBundle{}, now, path)
		listed, err := listDeletedOrganizations(ctx, store)
		if err != nil {
			t.Fatal(err)
		}
		order := make([]string, 0, len(listed))
		for _, row := range listed {
			order = append(order, row.TenantID)
		}
		want := "tenant_no_names,tenant_newer,tenant_same_a,tenant_same_b,tenant_older,tenant_unknown"
		if strings.Join(order, ",") != want {
			t.Fatalf("listed %v, want %s", order, want)
		}
		for _, row := range listed {
			if row.TenantID == "tenant_older" && (row.DisplayName != "Older Co" || row.Incarnation != "older-one") {
				t.Fatalf("a deletion carried from the file lost its name or lifetime: %+v", row)
			}
			// Normalisation names an organization nobody named by its id; the id is not shown as its name.
			if row.TenantID == "tenant_newer" && row.DisplayName != "" {
				t.Fatalf("the internal id is offered as a name: %+v", row)
			}
		}
	})
}

// failingDeletedOrganizationsStoreForTest is a registry one of whose reads fails.
type failingDeletedOrganizationsStoreForTest struct {
	*adminTenantModelStore
	failing string
}

var errDeletedOrganizationsReadForTest = errors.New("the read failed")

func (s failingDeletedOrganizationsStoreForTest) List(ctx context.Context) ([]adminTenantModel, error) {
	if s.failing == "list" {
		return nil, errDeletedOrganizationsReadForTest
	}
	return s.adminTenantModelStore.List(ctx)
}

func (s failingDeletedOrganizationsStoreForTest) DeletedTenantsChecked(ctx context.Context) ([]tenantDeletion, error) {
	if s.failing == "deletions" {
		return nil, errDeletedOrganizationsReadForTest
	}
	return s.adminTenantModelStore.DeletedTenantsChecked(ctx)
}

func (s failingDeletedOrganizationsStoreForTest) PurgeOrdersChecked(ctx context.Context) ([]tenantPurgeOrder, error) {
	if s.failing == "orders" {
		return nil, errDeletedOrganizationsReadForTest
	}
	return s.adminTenantModelStore.PurgeOrdersChecked(ctx)
}

func (s failingDeletedOrganizationsStoreForTest) DeletedTenantNamesChecked(ctx context.Context) (map[string]string, error) {
	if s.failing == "names" {
		return nil, errDeletedOrganizationsReadForTest
	}
	return s.adminTenantModelStore.DeletedTenantNamesChecked(ctx)
}

// A read that fails is a 503, never a shorter list: a list missing a deletion reads as "nothing else awaits erasure".
func TestTheDeletedOrganizationsAreNotListedFromAPartialRead(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	base := newAdminTenantModelStore(model.PolicyBundle{}, now)
	made, err := base.Put(ctx, adminTenantModel{TenantID: "tenant_gone", DisplayName: "Gone Co", Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := base.DeleteTheIncarnation(ctx, made.TenantID, made.Incarnation); err != nil {
		t.Fatal(err)
	}
	for _, failing := range []string{"", "list", "deletions", "orders", "names"} {
		mux := http.NewServeMux()
		registerTenantAdminRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h },
			serverConfig{}, testEvaluator(), nil, failingDeletedOrganizationsStoreForTest{base, failing}, "", nil, nil, nil, nil,
			adminTenantExtraStores{}, "")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/tenants/deleted", nil))
		if failing == "" {
			// The control: the same store with nothing failing lists the deletion.
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Gone Co") {
				t.Fatalf("with every read answering: HTTP %d %s", rec.Code, rec.Body.String())
			}
			continue
		}
		if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "tenant_gone") {
			t.Fatalf("with %s unreadable: HTTP %d %s, want 503 and no list", failing, rec.Code, rec.Body.String())
		}
	}
}

// An Edge that pulls its configuration holds no erasure orders, so its list would say every erasure is unordered.
func TestAnEdgeSendsTheDeletedOrganizationsListToTheControlPlane(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	store := newAdminTenantModelStore(model.PolicyBundle{}, now)
	made, err := store.Put(ctx, adminTenantModel{TenantID: "tenant_gone", DisplayName: "Gone Co", Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, made.TenantID); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerTenantAdminRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h },
		serverConfig{}, testEvaluator(), nil, store, "", nil, nil, nil, nil, adminTenantExtraStores{}, "https://cp.example.invalid:9443")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/tenants/deleted", nil))
	if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "tenant_gone") {
		t.Fatalf("an Edge answered the list itself: HTTP %d %s", rec.Code, rec.Body.String())
	}
}
