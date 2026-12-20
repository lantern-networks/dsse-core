package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// Where the device CA registry is the shared store, erasing an organization withdrew its CAs from this node's
// copy only. The shared row kept them, so the next read of the row put them back, the control plane went on
// publishing them to every DSSE Edge, and a later write recorded the organization's excluded entries into the
// audit history the erasure had removed.

// erasureRow is a shared registry row holding, for the organization being erased, a CA and a stored entry that
// admits nothing, beside another organization's CA and an extension field from a newer release.
func erasureRow(t *testing.T) (raw []byte, goingCA, excluded string) {
	t.Helper()
	_, goingPEM := tenantCATestCA(t, "Going Device CA")
	_, stayingPEM := tenantCATestCA(t, "Staying Device CA")
	entry, excluded := excludedEntryFor(t, "tenant_northwind")
	raw, err := json.Marshal(map[string]any{
		"tenants": []tenantca.TenantCAEntry{
			{TenantID: "tenant_northwind", CAPEM: string(goingPEM)},
			entry,
			{TenantID: "tenant_acme", CAPEM: string(stayingPEM)},
		},
		"future_field": "keep",
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw, tenantCAFingerprint(t, goingPEM), excluded
}

// useSharedDeviceCARegistry makes this process a control plane whose device CA registry is the shared store.
func useSharedDeviceCARegistry(t *testing.T, store blobstore.Persister) {
	t.Helper()
	oldP, oldCP, oldTrust := tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs
	t.Cleanup(func() { tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = oldP, oldCP, oldTrust })
	tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = store, true, nil
}

func checkErasedFromRow(t *testing.T, row []byte, goingCA, excluded string) {
	t.Helper()
	if held := storedEntryFingerprints(t, row, "tenant_northwind"); held[goingCA] || held[excluded] {
		t.Fatalf("the shared row still holds the erased organization's entries: %v", held)
	}
	if len(storedEntryFingerprints(t, row, "tenant_acme")) != 1 {
		t.Fatal("the erasure took another organization's CA out of the shared row")
	}
	if !strings.Contains(string(row), `"future_field":"keep"`) {
		t.Fatal("the erasure dropped a field a newer release wrote into the row")
	}
}

func TestErasingAnOrganizationRemovesItFromTheSharedDeviceCARegistry(t *testing.T) {
	t.Chdir(t.TempDir())
	outbox := &recordingAdminAuditOutboxDeadReader{}
	handler, registry, _, _ := tenantCARoutesForTest(t, outbox)
	raw, goingCA, excluded := erasureRow(t)
	store := &transactionalCAFixture{raw: raw}
	useSharedDeviceCARegistry(t, store)
	if err := sharedTenantCARead(registry); err != nil || registry.Registrations()["tenant_northwind"] != 1 {
		t.Fatalf("the control failed: this node's copy does not hold the organization (err=%v)", err)
	}

	removed, err := purgeTenantDeviceCAs(context.Background(), registry, "postgres", nil, "tenant_northwind")
	if err != nil || removed != 2 {
		t.Fatalf("erasure removed %d entr(ies), err=%v; want its CA and its excluded entry", removed, err)
	}
	row, _ := store.Load()
	checkErasedFromRow(t, row, goingCA, excluded)
	// What every DSSE Edge is given: neither the config bundle nor the admission material names it.
	if registry.Registrations()["tenant_northwind"] != 0 {
		t.Fatal("this node's copy still holds the erased organization's CA")
	}
	published, err := readDeviceCARegistrations(registry, tenantCARegistryShared)
	if err != nil || published["tenant_northwind"] != "" {
		t.Fatalf("the admission material still carries the erased organization (err=%v)", err)
	}
	if section := deviceCABundleSection(registry, nil); section == nil || strings.Contains(string(section.Snapshot), goingCA) {
		t.Fatal("the config bundle still carries the erased organization's CA")
	}
	// Reading the row again does not bring it back.
	if err := sharedTenantCARead(registry); err != nil || registry.Registrations()["tenant_northwind"] != 0 {
		t.Fatalf("the next read of the shared row restored the erased organization (err=%v)", err)
	}

	// A later write by another organization records nothing for the erased one.
	_, laterPEM := tenantCATestCA(t, "Acme Device CA 2")
	if res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
		map[string]string{"tenant_id": "tenant_acme", "ca_pem": string(laterPEM)}); res.Code != http.StatusCreated {
		t.Fatalf("a later registration: HTTP %d %s", res.Code, res.Body)
	}
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	for _, audit := range outbox.insertedAudits {
		if audit.EventType == "tenant_ca_entry_excluded" && audit.TenantID == "tenant_northwind" {
			t.Fatalf("a later write recorded an exclusion for the erased organization: %+v", audit)
		}
	}
}

func TestAnErasureFailsWhenTheSharedDeviceCARegistryCannotBeWritten(t *testing.T) {
	t.Chdir(t.TempDir())
	_, registry, _, _ := tenantCARoutesForTest(t)
	raw, _, _ := erasureRow(t)
	store := &transactionalCAFixture{raw: raw, failCommit: true}
	useSharedDeviceCARegistry(t, store)
	if err := registry.ReplaceAuthoritative(raw); err != nil {
		t.Fatal(err)
	}
	removed, err := purgeTenantDeviceCAs(context.Background(), registry, "postgres", nil, "tenant_northwind")
	if err == nil {
		t.Fatalf("an erasure that could not write the shared registry reported success (removed %d)", removed)
	}
	if row, _ := store.Load(); string(row) != string(raw) {
		t.Fatal("a failed erasure changed the shared row")
	}
	if registry.Registrations()["tenant_northwind"] != 1 {
		t.Fatal("a failed erasure changed this node's copy, which the next read would undo without saying so")
	}
	store.failCommit = false
	if _, err := purgeTenantDeviceCAs(context.Background(), registry, "postgres", nil, "tenant_northwind"); err != nil {
		t.Fatalf("the retried erasure: %v", err)
	}
}

func TestErasingAnOrganizationRemovesItFromThePostgresDeviceCARegistry(t *testing.T) {
	p, _, _ := blobWriterPostgresFixture(t)
	p.key = "tenant_ca_registry"
	t.Chdir(t.TempDir())
	raw, goingCA, excluded := erasureRow(t)
	if err := p.Save(raw); err != nil {
		t.Fatal(err)
	}
	useSharedDeviceCARegistry(t, p)
	registry := tenantca.NewTenantCARegistry()
	if err := registry.ReplaceAuthoritative(raw); err != nil {
		t.Fatal(err)
	}
	removed, err := purgeTenantDeviceCAs(captureCPWriteLease(context.Background()), registry, "postgres", nil, "tenant_northwind")
	if err != nil || removed != 2 {
		t.Fatalf("erasure removed %d entr(ies), err=%v", removed, err)
	}
	row, err := p.Load()
	if err != nil {
		t.Fatal(err)
	}
	checkErasedFromRow(t, row, goingCA, excluded)
	if _, err := tenantca.RegistryFromSnapshot(row); err != nil {
		t.Fatalf("the erased row no longer reads as a registry: %v", err)
	}
}
