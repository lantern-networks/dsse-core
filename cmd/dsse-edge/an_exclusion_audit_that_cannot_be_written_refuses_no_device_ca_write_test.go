package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// While a stored entry that is not a CA waits for its audit record, every organization's device CA change used to
// demand that record first, and refuse when it could not be written: the outbox was unavailable, or one line of
// the excluded organization's audit history could not be read. Withdrawing a compromised CA was refused with it,
// and that CA stayed trusted. The record is now retried on later writes, and the entry it is about stays in the
// saved registry until then, admitting nothing.

// excludedEntryFor is a stored entry that is not a CA: a device's own certificate, kept for tenant by an older
// release that did not check what it saved.
func excludedEntryFor(t *testing.T, tenant string) (tenantca.TenantCAEntry, string) {
	t.Helper()
	_, caPEM, key := deviceAdmissionTestCA(t, "Issuing CA of "+tenant)
	leaf := deviceLeafSignedBy(t, key, caPEM, tenant+"-laptop")
	return tenantca.TenantCAEntry{TenantID: tenant, CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))},
		tenantca.CAAnchorKey(leaf)
}

func northwindCARequest(t *testing.T, handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("authorization", "Bearer "+testTenantCANorthwindBearer)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func setOutboxInsertErr(outbox *recordingAdminAuditOutboxDeadReader, err error) {
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	outbox.insertErr = err
}

func TestAnExclusionAuditThatCannotBeWrittenStopsNoWithdrawalFromAFile(t *testing.T) {
	outbox := &recordingAdminAuditOutboxDeadReader{}
	handler, registry, trust, path := tenantCARoutesForTest(t, outbox)
	_, outgoingPEM := tenantCATestCA(t, "Northwind Device CA 2026")
	_, replacementPEM := tenantCATestCA(t, "Northwind Device CA 2028")
	for _, caPEM := range [][]byte{outgoingPEM, replacementPEM} {
		if res := northwindCARequest(t, handler, http.MethodPost, "/admin/tenant-cas", map[string]string{"ca_pem": string(caPEM)}); res.Code != http.StatusCreated {
			t.Fatalf("register: HTTP %d %s", res.Code, res.Body)
		}
	}
	entry, excluded := excludedEntryFor(t, "tenant_acme")
	legacy, err := json.Marshal(tenantca.TenantCARegistryFile{Tenants: []tenantca.TenantCAEntry{entry}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Adopt(legacy); err != nil || !registry.HasStoredExclusions() {
		t.Fatalf("the control failed: the registry holds no excluded entry (err=%v)", err)
	}
	setOutboxInsertErr(outbox, errors.New("outbox unavailable"))

	outgoing := tenantCAFingerprint(t, outgoingPEM)
	res := northwindCARequest(t, handler, http.MethodDelete, "/admin/tenant-cas/tenant_northwind/"+outgoing, nil)
	if res.Code != http.StatusOK {
		t.Fatalf("withdrawing a CA was refused because another organization's exclusion audit could not be "+
			"written: HTTP %d %s", res.Code, res.Body)
	}
	if trustStoreHoldsAnchor(trust, outgoing) {
		t.Fatal("the withdrawn CA is still in the device trust set")
	}
	if pending := registry.PendingWithdrawals(""); len(pending) != 0 {
		t.Fatalf("the withdrawal was left unfinished, which refuses every other organization's changes: %v", pending)
	}
	if storedFileFingerprints(t, path, "tenant_northwind")[outgoing] {
		t.Fatal("the withdrawn CA is still in the saved registry")
	}
	if !storedFileFingerprints(t, path, "tenant_acme")[excluded] {
		t.Fatal("the excluded entry was dropped from the saved registry before its audit was written")
	}

	// Delivery recovers, and the next change by anybody records the exclusion and drops the entry.
	setOutboxInsertErr(outbox, nil)
	_, laterPEM := tenantCATestCA(t, "Northwind Device CA 2030")
	if res := northwindCARequest(t, handler, http.MethodPost, "/admin/tenant-cas", map[string]string{"ca_pem": string(laterPEM)}); res.Code != http.StatusCreated {
		t.Fatalf("register after recovery: HTTP %d %s", res.Code, res.Body)
	}
	if storedFileFingerprints(t, path, "tenant_acme")[excluded] || registry.HasStoredExclusions() {
		t.Fatal("the excluded entry was kept after its audit was written")
	}
	if !outboxHoldsExclusion(outbox, "tenant_acme", excluded) {
		t.Fatal("no exclusion record reached the outbox for the excluded entry")
	}
}

func TestAnExclusionAuditThatCannotBeWrittenStopsNoSharedWithdrawal(t *testing.T) {
	outbox := &recordingAdminAuditOutboxDeadReader{insertErr: errors.New("outbox unavailable")}
	handler, _, _, _ := tenantCARoutesForTest(t, outbox)
	oldP, oldCP, oldTrust := tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs
	t.Cleanup(func() { tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = oldP, oldCP, oldTrust })
	_, outgoingPEM := tenantCATestCA(t, "Northwind Device CA 2026")
	_, replacementPEM := tenantCATestCA(t, "Northwind Device CA 2028")
	entry, excluded := excludedEntryFor(t, "tenant_acme")
	raw, err := json.Marshal(tenantca.TenantCARegistryFile{Tenants: []tenantca.TenantCAEntry{
		{TenantID: "tenant_northwind", CAPEM: string(outgoingPEM)},
		{TenantID: "tenant_northwind", CAPEM: string(replacementPEM)},
		entry,
	}})
	if err != nil {
		t.Fatal(err)
	}
	store := &transactionalCAFixture{raw: raw}
	tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = store, true, nil

	outgoing := tenantCAFingerprint(t, outgoingPEM)
	res := northwindCARequest(t, handler, http.MethodDelete, "/admin/tenant-cas/tenant_northwind/"+outgoing, nil)
	if res.Code != http.StatusOK {
		t.Fatalf("withdrawing a CA was refused because another organization's exclusion audit could not be "+
			"written: HTTP %d %s", res.Code, res.Body)
	}
	row, _ := store.Load()
	if storedEntryFingerprints(t, row, "tenant_northwind")[outgoing] {
		t.Fatal("the withdrawn CA is still in the committed registry")
	}
	if !storedEntryFingerprints(t, row, "tenant_acme")[excluded] {
		t.Fatal("the excluded entry was dropped from the committed registry before its audit was written")
	}

	setOutboxInsertErr(outbox, nil)
	_, laterPEM := tenantCATestCA(t, "Northwind Device CA 2030")
	if res := northwindCARequest(t, handler, http.MethodPost, "/admin/tenant-cas", map[string]string{"ca_pem": string(laterPEM)}); res.Code != http.StatusCreated {
		t.Fatalf("register after recovery: HTTP %d %s", res.Code, res.Body)
	}
	row, _ = store.Load()
	if storedEntryFingerprints(t, row, "tenant_acme")[excluded] {
		t.Fatal("the excluded entry was kept after its audit was written")
	}
	if !outboxHoldsExclusion(outbox, "tenant_acme", excluded) {
		t.Fatal("no exclusion record reached the outbox for the excluded entry")
	}
}

// One line of the excluded organization's audit history that cannot be read does not keep the record from
// being written: it is read as "not yet recorded".
func TestAnUnreadableAuditLineDoesNotStopTheExclusionRecord(t *testing.T) {
	dir := t.TempDir()
	writer, err := logs.NewWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	writer.SetTenantPartitionedFiles("audit.log.jsonl")
	history := filepath.Join(dir, "tenants", logs.SafeTenantSegment("tenant_acme"), "audit.log.jsonl")
	if err := os.MkdirAll(filepath.Dir(history), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(history, []byte("{\"tenant_id\":\"tenant_acme\",\"id\":\"older\"}\n{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ReadJSONLForTenant("tenant_acme", "audit.log.jsonl"); err == nil {
		t.Fatal("the control failed: the damaged history reads cleanly")
	}
	_, excluded := excludedEntryFor(t, "tenant_acme")
	record := deviceCAExclusionRecorder(context.Background(), writer, nil, testEvaluator())
	if err := record("tenant_acme", excluded); err != nil {
		t.Fatalf("an unreadable audit line refused the exclusion record: %v", err)
	}
	saved, err := os.ReadFile(history)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), `"tenant_ca_entry_excluded"`) || !strings.Contains(string(saved), excluded) {
		t.Fatalf("the exclusion record was not written:\n%s", saved)
	}
}

func outboxHoldsExclusion(outbox *recordingAdminAuditOutboxDeadReader, tenant, fingerprint string) bool {
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	for _, row := range outbox.insertedAudits {
		if row.EventType == "tenant_ca_entry_excluded" && row.TenantID == tenant && row.Metadata["ca_sha256"] == fingerprint {
			return true
		}
	}
	return false
}
