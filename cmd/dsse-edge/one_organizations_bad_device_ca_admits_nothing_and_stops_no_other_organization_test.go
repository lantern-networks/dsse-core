package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/tenantca"
)

// A registration saved by a release that did not check it can be stored already: an entry that is not a CA,
// or a CA that was valid when it was saved and has since lapsed. One organization's entry like that must not
// stop any other organization's devices from being admitted, and must not admit anything itself.
//
// The entry that is not a CA here is another organization's device certificate. Held as an anchor, it is the
// whole chain that device's certificate verifies to, so the device is identified as the organization whose
// entry it is; held beside that device's real CA, the chain names two organizations and the device is refused.
// Before this, the control plane refused the whole registration list for it, and with it every Edge's request
// for admission material, while the config bundle carried it to every Edge as an anchor.
func TestOneOrganizationsBadDeviceCAAdmitsNothingAndStopsNoOtherOrganization(t *testing.T) {
	var logged bytes.Buffer
	previousLog := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(previousLog) })

	const alpha, bravo, charlie = "tenant_left_out_alpha", "tenant_left_out_bravo", "tenant_left_out_charlie"
	_, alphaPEM, alphaKey := deviceAdmissionTestCA(t, "Alpha Device CA")
	alphaDevice := deviceLeafSignedBy(t, alphaKey, alphaPEM, "alpha-laptop")
	bravoEntry := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: alphaDevice.Raw})
	_, charliePEM, charlieKey := deviceCAValidFor(t, "Charlie Lapsed Device CA", -48*time.Hour, -time.Hour)
	charlieDevice := deviceLeafSignedBy(t, charlieKey, charliePEM, "charlie-laptop")
	raw, err := json.Marshal(tenantca.TenantCARegistryFile{Tenants: []tenantca.TenantCAEntry{
		{TenantID: alpha, CAPEM: string(alphaPEM)},
		{TenantID: bravo, CAPEM: string(bravoEntry)},
		{TenantID: charlie, CAPEM: string(charliePEM)},
	}})
	if err != nil {
		t.Fatal(err)
	}

	// What a handshake decides: the chain the device's certificate verifies to against the registry's pool,
	// and the organization that chain resolves to.
	admittedAs := func(reg *tenantca.TenantCARegistry, device *x509.Certificate) (string, bool) {
		chains, err := device.Verify(x509.VerifyOptions{Roots: reg.CertPool(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			return "", false
		}
		return reg.TenantForVerifiedChains(chains)
	}
	check := func(path string, reg *tenantca.TenantCARegistry) {
		t.Helper()
		if tenant, ok := admittedAs(reg, alphaDevice); !ok || tenant != alpha {
			t.Fatalf("%s: alpha's device is admitted as %q/%v, want %q", path, tenant, ok, alpha)
		}
		if n := reg.Registrations()[bravo]; n != 0 {
			t.Fatalf("%s: the entry that is not a CA is held as %d anchor(s) for bravo", path, n)
		}
		if tenant, ok := admittedAs(reg, charlieDevice); ok {
			t.Fatalf("%s: a device under a lapsed CA was admitted as %q", path, tenant)
		}
		listed := false
		for _, fact := range reg.Facts(time.Now()) {
			listed = listed || (fact.TenantID == charlie && fact.Expired)
		}
		if !listed {
			t.Fatalf("%s: the lapsed CA must stay listed as expired, so the lapse can be seen", path)
		}
	}

	// The config bundle, as an Edge that pulls its configuration applies it.
	fromBundle := tenantca.NewTenantCARegistry()
	if _, _, err := applyDeviceCABundleSection(fromBundle, &deviceCARegistryBundle{
		Snapshot: raw, Tenants: []string{alpha, bravo, charlie}, Complete: true,
		ManagedComplete: true, ManagedTenants: []string{},
	}, nil, t.Logf); err != nil {
		t.Fatalf("config bundle: %v", err)
	}
	check("config bundle", fromBundle)

	// The registry file an Edge keeps as its cache, read at start-up.
	cache := filepath.Join(t.TempDir(), "device-ca-registry.json")
	if err := os.WriteFile(cache, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fromCache, err := tenantca.LoadTenantCARegistry(cache)
	if err != nil {
		t.Fatalf("cache file: %v", err)
	}
	check("cache file", fromCache)

	// The control plane's own reading of the stored row, which is what the bundle is published from.
	fromRow, err := tenantca.RegistryFromSnapshot(raw)
	if err != nil {
		t.Fatalf("stored row: %v", err)
	}
	check("stored row", fromRow)

	// The admission material every Edge asks the control plane for. It answered 503 to every Edge for this row.
	snapshot, err := decodeDeviceCARegistrations(raw)
	if err != nil {
		t.Fatalf("the registration list was refused for one organization's entry: %v", err)
	}
	if !strings.Contains(snapshot[alpha], string(alphaPEM)) || snapshot[bravo] != "" {
		t.Fatalf("admission registrations: alpha=%q bravo=%q", snapshot[alpha], snapshot[bravo])
	}
	previousShared := tenantCARegistryShared
	tenantCARegistryShared = &authorityMemoryCAS{data: raw}
	t.Cleanup(func() { tenantCARegistryShared = previousShared })
	transport := newTenantTransportAuthority(nil, nil, time.Now)
	device := newTenantDeviceAuthority(nil, nil, time.Now)
	for _, tenant := range []string{alpha, bravo} {
		if _, err := transport.EnsureCA(tenant, tenant+".dsse.invalid"); err != nil {
			t.Fatal(err)
		}
		if _, err := device.EnsureCA(tenant, tenant); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerTenantTransportMaterialRoute(mux, transport, nil, device, "test-token", time.Hour, tenantca.NewTenantCARegistry(), true)
	req := httptest.NewRequest(http.MethodPost, "/tenant-edge-material",
		strings.NewReader(`{"tenants":["`+alpha+`","`+bravo+`"]}`))
	req.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("admission material: HTTP %d, want 200 — %s", w.Code, w.Body.String())
	}
	var answer struct {
		DeviceIdentity []tenantDeviceMaterial `json:"device_identity"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	material := map[string]tenantDeviceMaterial{}
	for _, m := range answer.DeviceIdentity {
		material[m.TenantID] = m
	}
	if m := material[alpha]; !m.AdmissionComplete || !strings.Contains(m.AdmissionCAPEM, string(alphaPEM)) {
		t.Fatal("alpha's registered CA did not reach its admission material")
	}
	m, ok := material[bravo]
	if !ok || !m.AdmissionComplete || strings.Contains(m.AdmissionCAPEM, string(bravoEntry)) {
		t.Fatal("bravo's material is missing, or carries the entry that is not a CA")
	}
	for _, cert := range certificatesInPEM([]byte(m.AdmissionCAPEM)) {
		if !cert.IsCA {
			t.Fatal("bravo's admission set holds a certificate that is not a CA")
		}
	}

	// And the log names the entry that was left out.
	if line := logged.String(); !strings.Contains(line, "tenant_ca_entry_left_out tenant=\""+bravo+"\"") ||
		!strings.Contains(line, tenantca.CAAnchorKey(alphaDevice)) {
		t.Fatalf("no log line names the entry left out:\n%s", line)
	}
}
