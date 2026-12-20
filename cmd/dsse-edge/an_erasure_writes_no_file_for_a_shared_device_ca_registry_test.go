package main

import (
	"context"
	"crypto/x509"
	"os"
	"testing"

	"github.com/lantern-networks/dsse-core/tenantca"
)

// The registry flag can name the shared store rather than a file: "postgres", or its import form. The erasure
// saved the registry to that value as a relative path, leaving a file named after the store in the process's
// working directory, on a control plane that holds the shared store and on a DSSE Edge that pulls its
// configuration and holds no handle on it.
func TestAnErasureWritesNoFileForASharedDeviceCARegistry(t *testing.T) {
	for _, shape := range []struct {
		name, flag string
		shared     bool
	}{
		{name: "control plane holding the shared store", flag: "postgres", shared: true},
		{name: "edge given the shared store's flag", flag: "postgres"},
		{name: "edge given the import form", flag: "postgres+import:seed.json"},
	} {
		t.Run(shape.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			registry := &tenantca.TenantCARegistry{Pool: x509.NewCertPool()}
			if _, err := registry.Register("tenant_going", purgeTestCA(t, "Going CA")); err != nil {
				t.Fatal(err)
			}
			if _, err := registry.Register("tenant_staying", purgeTestCA(t, "Staying CA")); err != nil {
				t.Fatal(err)
			}
			if shape.shared {
				snapshot, err := registry.Snapshot()
				if err != nil {
					t.Fatal(err)
				}
				useSharedDeviceCARegistry(t, &transactionalCAFixture{raw: snapshot})
			} else {
				oldP := tenantCARegistryShared
				t.Cleanup(func() { tenantCARegistryShared = oldP })
				tenantCARegistryShared = nil
			}
			trust := &recordingTrustStore{missing: true}
			removed, err := purgeTenantDeviceCAs(context.Background(), registry, shape.flag, trust, "tenant_going")
			if err != nil || removed != 1 {
				t.Fatalf("erasure removed %d, err=%v", removed, err)
			}
			if registry.Registrations()["tenant_going"] != 0 || len(trust.withdrawn) != 1 {
				t.Fatal("the control failed: the erasure did not take the CA out of this node")
			}
			entries, err := os.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				t.Errorf("the erasure wrote %q into the working directory for a shared registry", entry.Name())
			}
		})
	}
}
