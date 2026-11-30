package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/grantstore"
	"github.com/lantern-networks/dsse-core/model"
)

// edgeForErasureTest is an Edge's registry, enrolled ledger and grants, holding the organizations given — each with a
// device and a grant — as the control plane sent them.
func edgeForErasureTest(t *testing.T, now time.Time, held ...adminTenantModel) (*adminTenantModelStore, *enrolledinventory.Ledger, *grantstore.Store) {
	t.Helper()
	registry, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "edge-tenants.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	ledger := enrolledinventory.NewLedger()
	grants := grantstore.NewStore()
	for _, org := range held {
		if _, err := registry.Put(withTheIncarnationsCarried(context.Background()), org, now); err != nil {
			t.Fatal(err)
		}
		holdADeviceAndAGrantForTest(t, ledger, grants, org, "device-of-"+org.Incarnation, now)
	}
	previous := theGrantStore.Load()
	theGrantStore.Store(grants)
	t.Cleanup(func() { theGrantStore.Store(previous) })
	return registry, ledger, grants
}

func holdADeviceAndAGrantForTest(t *testing.T, ledger *enrolledinventory.Ledger, grants *grantstore.Store, org adminTenantModel, device string, now time.Time) {
	t.Helper()
	if _, err := ledger.EnrollGroupForTenant(device, org.TenantID, org.TenantID, "", "", now.Format(time.RFC3339), false); err != nil {
		t.Fatal(err)
	}
	g := accessIngestGrant("grant-of-"+device, now)
	g.TenantID, g.TenantIncarnation = org.TenantID, org.Incarnation
	if _, err := grants.Mint(g, time.Hour, now); err != nil {
		t.Fatal(err)
	}
}

// applyTheControlPlanesOrganizationsForTest applies a control plane's organizations section as an Edge does: the
// organizations, the deletions, then the erasure orders, from a signed bundle.
func applyTheControlPlanesOrganizationsForTest(t *testing.T, registry *adminTenantModelStore, ledger *enrolledinventory.Ledger, section *tenantModelBundle, now time.Time) {
	t.Helper()
	ctx := context.Background()
	targets := configApplyTargets{tenantModels: registry, enrolled: ledger, nodeName: "edge-test"}
	for _, tenant := range section.Tenants {
		if !eraseAnEarlierLifetimeBeforeTakingUp(ctx, targets, configBundlePayload{Tenants: section, signatureVerified: true}, tenant, now) {
			t.Fatalf("tenant %q was not taken up", tenant.TenantID)
		}
		if _, err := registry.Put(withTheIncarnationsCarried(ctx), tenant, now); err != nil {
			t.Fatal(err)
		}
	}
	held, _ := registry.List(ctx)
	if _, err := applyCarriedTenantDeletions(ctx, registry, section, held); err != nil {
		t.Fatal(err)
	}
	applyCarriedTenantPurges(ctx, targets, configBundlePayload{Tenants: section, signatureVerified: true}, "edge-test", now)
}

// Nineteenth review of 2026-11-20, P1, on a real PostgreSQL, as the review's first end condition: an Edge holding a
// customer's registered device is stopped for maintenance; the customer is deleted and erased; the Edge comes back.
// The control plane's erasure completes and it still carries the deletion and the order, so the Edge erases the
// organization — its device is no longer registered and its grant is gone — and another customer's device and grant
// stay. The same configuration received again is answered as done.
func TestAnEdgeStoppedWhileAnOrganizationWasErasedErasesItOnReturnOnPostgres(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	const gone, kept = "maintenance-gone-org", "maintenance-kept-org"
	cp := tenantRegistryOnPostgresForTest(t, ctx, "", gone, kept)
	goneOrg, err := cp.Put(ctx, adminTenantModel{TenantID: gone, Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	keptOrg, err := cp.Put(ctx, adminTenantModel{TenantID: kept, Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	// The Edge has both, each with a registered device and a grant; then it is stopped.
	registry, ledger, grants := edgeForErasureTest(t, now, goneOrg, keptOrg)

	// The operator deletes and erases the customer while the Edge is away.
	if err := cp.DeleteTheIncarnation(ctx, gone, goneOrg.Incarnation); err != nil {
		t.Fatal(err)
	}
	if err := cp.OrderPurge(gone, goneOrg.Incarnation, now); err != nil {
		t.Fatal(err)
	}
	deletions, err := cp.DeletedTenantsChecked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	result := purgeAdminTenantData(erasingTheRecordedDeletion(ctx, deletions, gone), "cp", gone, cp.db, nil, nil,
		enrolledinventory.NewLedger(), nil, nil, "", nil, nil, adminTenantExtraStores{}, nil, now)
	if !result.Complete {
		t.Fatalf("the control plane's erasure did not complete: %v; not counted: %v", result.Failures, result.Remaining.NotCounted)
	}
	// What the control plane serves next still carries the deletion, with the incarnation deleted, and the order.
	section := &tenantModelBundle{}
	if section.Tenants, err = cp.List(ctx); err != nil {
		t.Fatal(err)
	}
	if section.Deleted, err = cp.DeletedTenantsChecked(ctx); err != nil {
		t.Fatal(err)
	}
	if section.PurgeOrders, err = cp.PurgeOrdersChecked(ctx); err != nil {
		t.Fatal(err)
	}
	carriesDeletion, carriesOrder := false, false
	for _, d := range section.Deleted {
		carriesDeletion = carriesDeletion || d.TenantID == gone && d.Incarnation == goneOrg.Incarnation
	}
	for _, o := range section.PurgeOrders {
		carriesOrder = carriesOrder || o.TenantID == gone && o.Incarnation == goneOrg.Incarnation
	}
	if !carriesDeletion || !carriesOrder {
		t.Fatalf("after its own erasure the control plane no longer carries the deletion (%v) or the order (%v)", carriesDeletion, carriesOrder)
	}

	// The Edge comes back and applies it, twice.
	for round := 0; round < 2; round++ {
		applyTheControlPlanesOrganizationsForTest(t, registry, ledger, section, now)
		if l, _ := registry.OrganizationLifetime(ctx, gone); l.Incarnation != "" {
			t.Fatalf("round %d: the Edge still holds the erased organization: %+v", round, l)
		}
		if _, held := ledger.EntryFor("device-of-" + goneOrg.Incarnation); held {
			t.Fatalf("round %d: the erased organization's device is still registered on the Edge", round)
		}
		if grants.CountForTenant(gone) != 0 {
			t.Fatalf("round %d: the erased organization's grant is still held on the Edge", round)
		}
		if _, held := ledger.EntryFor("device-of-" + keptOrg.Incarnation); !held || grants.CountForTenant(kept) != 1 {
			t.Fatalf("round %d: another customer's device or grant went with the erasure", round)
		}
	}
}

// Nineteenth review of 2026-11-20, the second end condition: where an organization's id is taken up again — a path
// that does not mint one — an Edge that held the earlier lifetime erases it before it takes up the later one, and an
// order of the earlier lifetime sent again afterwards erases nothing of the later one's: its device and its grant stay.
func TestAnOrderOfAnEarlierLifetimeLeavesTheLaterOne(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	earlier := adminTenantModel{TenantID: "reused-id", DisplayName: "reused-id", Status: "active", Incarnation: "the-earlier"}
	registry, ledger, grants := edgeForErasureTest(t, now, earlier)

	// The control plane deleted and erased the earlier lifetime, and made the id again; the Edge was away.
	later := adminTenantModel{TenantID: "reused-id", DisplayName: "reused-id", Status: "active", Incarnation: "the-later"}
	applyTheControlPlanesOrganizationsForTest(t, registry, ledger, &tenantModelBundle{Tenants: []adminTenantModel{later},
		PurgeOrders: []tenantPurgeOrder{{TenantID: "reused-id", Incarnation: "the-earlier"}}}, now)
	if l, _ := registry.OrganizationLifetime(ctx, "reused-id"); l.Incarnation != "the-later" {
		t.Fatalf("the later lifetime was not taken up: %+v", l)
	}
	if _, held := ledger.EntryFor("device-of-the-earlier"); held || grants.CountForTenant("reused-id") != 0 {
		t.Fatal("what the Edge held of the earlier lifetime was taken up as the later one's")
	}
	// The later lifetime's device and grant.
	holdADeviceAndAGrantForTest(t, ledger, grants, later, "device-of-the-later", now)

	// The earlier lifetime's deletion and order are sent again — the order naming its lifetime, and one naming none.
	for _, section := range []*tenantModelBundle{
		{Deleted: []tenantDeletion{{TenantID: "reused-id", Incarnation: "the-earlier"}}, PurgeOrders: []tenantPurgeOrder{{TenantID: "reused-id", Incarnation: "the-earlier"}}},
		{PurgeOrders: []tenantPurgeOrder{{TenantID: "reused-id", Incarnation: "the-earlier"}}},
		{PurgeOrders: []tenantPurgeOrder{{TenantID: "reused-id"}}},
	} {
		applyTheControlPlanesOrganizationsForTest(t, registry, ledger, section, now)
		if l, _ := registry.OrganizationLifetime(ctx, "reused-id"); l.Incarnation != "the-later" {
			t.Fatalf("the earlier lifetime's deletion took the later one: %+v", l)
		}
		if _, held := ledger.EntryFor("device-of-the-later"); !held || grants.CountForTenant("reused-id") != 1 {
			t.Fatal("the earlier lifetime's order erased the later one's device or grant")
		}
	}
}
