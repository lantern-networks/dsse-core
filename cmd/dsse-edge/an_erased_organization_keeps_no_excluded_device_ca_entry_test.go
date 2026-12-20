package main

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/tenantca"
)

// An organization whose only stored device CA entry is one that admits nothing (a device's own certificate,
// saved by an older release) kept that entry after its data was erased: the erasure looked only at the entries
// that admit, found none, and saved nothing. The certificate's subject can name one of its devices, and the next
// save by anybody wrote an exclusion record into the audit history the erasure had just removed.
func TestAnErasedOrganizationKeepsNoExcludedDeviceCAEntry(t *testing.T) {
	raw, excluded := legacyDeviceCARegistry(t) // tenant_acme: a CA; tenant_northwind: only its device's certificate
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := tenantca.LoadTenantCARegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	recordedFor := map[string]int{}
	registry.SetExclusionAudit(func(tenant, _ string) error {
		mu.Lock()
		defer mu.Unlock()
		recordedFor[tenant]++
		return nil
	})
	deviceCAsLeft := func() int64 {
		footprint := countAdminTenantFootprint(context.Background(), "node", "tenant_northwind", nil, nil, nil, nil, nil,
			registry, nil, adminTenantExtraStores{}, time.Now())
		for _, row := range footprint.Stores {
			if row.Store == "device_cas" {
				return row.Count
			}
		}
		return -1
	}
	if n := deviceCAsLeft(); n != 1 {
		t.Fatalf("the control failed: the excluded entry is not counted as the organization's (device_cas=%d)", n)
	}

	removed, err := purgeTenantDeviceCAs(context.Background(), registry, path, nil, "tenant_northwind")
	if err != nil || removed != 1 {
		t.Fatalf("erasure removed %d entr(ies), err=%v; want the one excluded entry", removed, err)
	}
	if storedFileFingerprints(t, path, "tenant_northwind")[excluded] {
		t.Fatal("the erased organization's excluded entry is still in the saved registry")
	}
	if n := deviceCAsLeft(); n != 0 {
		t.Fatalf("the erasure left %d device CA entr(ies) for the erased organization", n)
	}

	// A later save by anybody writes no record for the erased organization.
	if err := registry.Save(path); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if recordedFor["tenant_northwind"] != 0 {
		t.Fatalf("an exclusion record was written for the erased organization %d time(s)", recordedFor["tenant_northwind"])
	}
	reloaded, err := tenantca.LoadTenantCARegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Registrations(); len(got) != 1 || got["tenant_acme"] != 1 || reloaded.HasStoredExclusions() {
		t.Fatalf("after the erasure the registry holds %v (excluded entries kept: %v)", got, reloaded.HasStoredExclusions())
	}
}
