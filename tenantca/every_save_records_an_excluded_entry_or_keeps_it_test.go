package tenantca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A stored entry that is not a CA admits nothing, and every way of saving the registry keeps it until the audit
// record naming it has been written: a save to the shared store, which first merges the shared view, and the
// withdrawal intent a file-backed withdrawal writes before either half changes. A record that cannot be written
// refuses neither save.

// excludedDeviceEntry is a device's own certificate stored as an organization's CA by an older release.
func excludedDeviceEntry(t *testing.T, tenant string) (TenantCAEntry, string) {
	t.Helper()
	ca, caKey, _ := mkCA(t, "Issuing CA of "+tenant)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: tenant + "-laptop"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := CAAnchorKey(&x509.Certificate{Raw: der})
	return TenantCAEntry{TenantID: tenant, CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}, sum
}

func savedFingerprints(t *testing.T, raw []byte, tenant string) map[string]bool {
	t.Helper()
	var doc TenantCARegistryFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("saved registry is unreadable: %v", err)
	}
	out := map[string]bool{}
	for _, entry := range doc.Tenants {
		if entry.TenantID != tenant {
			continue
		}
		certs, err := ParseCACertsPEM([]byte(entry.CAPEM))
		if err != nil {
			t.Fatal(err)
		}
		for _, cert := range certs {
			out[CAAnchorKey(cert)] = true
		}
	}
	return out
}

// exclusionRecorder answers with fail until told otherwise, and counts what it was asked to record.
type exclusionRecorder struct {
	fail  error
	asked map[string]int
}

func (r *exclusionRecorder) record(tenant, fingerprint string) error {
	if r.asked == nil {
		r.asked = map[string]int{}
	}
	r.asked[tenant+"/"+fingerprint]++
	return r.fail
}

func TestASharedSaveKeepsTheSharedViewsExcludedEntryUntilItIsRecorded(t *testing.T) {
	_, _, acmePEM := mkCA(t, "Acme Device CA")
	entry, excluded := excludedDeviceEntry(t, "tenant_northwind")
	seed, err := json.Marshal(TenantCARegistryFile{Tenants: []TenantCAEntry{{TenantID: "tenant_acme", CAPEM: string(acmePEM)}, entry}})
	if err != nil {
		t.Fatal(err)
	}
	shared := &memPersister{data: seed}
	// A node that has not read the shared view: the entry is known only to the view it merges on save.
	node := NewTenantCARegistry()
	recorder := &exclusionRecorder{fail: errors.New("audit unavailable")}
	node.SetExclusionAudit(recorder.record)
	_, bravoPEM := selfSignedCAForTest(t, "Bravo Device CA")
	if _, err := node.Register("tenant_bravo", bravoPEM); err != nil {
		t.Fatal(err)
	}

	if err := node.SaveTo(shared); err != nil {
		t.Fatalf("an exclusion record that could not be written refused the shared save: %v", err)
	}
	if recorder.asked["tenant_northwind/"+excluded] == 0 {
		t.Fatal("the shared view's excluded entry was never offered for its audit record")
	}
	if !savedFingerprints(t, shared.data, "tenant_northwind")[excluded] {
		t.Fatal("the shared save dropped the excluded entry although its audit record was not written")
	}
	if len(savedFingerprints(t, shared.data, "tenant_acme")) != 1 || len(savedFingerprints(t, shared.data, "tenant_bravo")) != 1 {
		t.Fatal("the shared save lost an admitting CA")
	}

	recorder.fail = nil
	_, laterPEM := selfSignedCAForTest(t, "Bravo Device CA 2")
	if _, err := node.Register("tenant_bravo", laterPEM); err != nil {
		t.Fatal(err)
	}
	if err := node.SaveTo(shared); err != nil {
		t.Fatal(err)
	}
	if savedFingerprints(t, shared.data, "tenant_northwind")[excluded] {
		t.Fatal("the excluded entry was kept after its audit record was written")
	}
	if node.HasStoredExclusions() {
		t.Fatal("the node still keeps an entry whose record was written")
	}
}

func TestAWithdrawalIntentRecordsAnExcludedEntryOrKeepsIt(t *testing.T) {
	outgoing, _, outgoingPEM := mkCA(t, "Acme Device CA 2026")
	_, _, replacementPEM := mkCA(t, "Acme Device CA 2028")
	entry, excluded := excludedDeviceEntry(t, "tenant_northwind")
	raw, err := json.Marshal(TenantCARegistryFile{Tenants: []TenantCAEntry{
		{TenantID: "tenant_acme", CAPEM: string(outgoingPEM)},
		{TenantID: "tenant_acme", CAPEM: string(replacementPEM)},
		entry,
	}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := LoadTenantCARegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	recorder := &exclusionRecorder{fail: errors.New("audit unavailable")}
	reg.SetExclusionAudit(recorder.record)
	reg.BeginTrustWithdrawal("tenant_acme", CAAnchorKey(outgoing))

	intent := func() []byte {
		t.Helper()
		if err := reg.SavePendingWithdrawals(path); err != nil {
			t.Fatalf("an exclusion record that could not be written refused the withdrawal intent: %v", err)
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc TenantCARegistryFile
		if err := json.Unmarshal(saved, &doc); err != nil || len(doc.PendingWithdrawals) != 1 {
			t.Fatalf("the withdrawal intent was not written: %v %s", err, saved)
		}
		return saved
	}
	if saved := intent(); !savedFingerprints(t, saved, "tenant_northwind")[excluded] {
		t.Fatal("the withdrawal intent dropped the excluded entry although its audit record was not written")
	}
	if recorder.asked["tenant_northwind/"+excluded] == 0 {
		t.Fatal("the withdrawal intent did not offer the excluded entry for its audit record")
	}

	recorder.fail = nil
	if saved := intent(); savedFingerprints(t, saved, "tenant_northwind")[excluded] {
		t.Fatal("the withdrawal intent kept the excluded entry after its audit record was written")
	}
}
