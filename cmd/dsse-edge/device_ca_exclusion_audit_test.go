package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/tenantca"
)

func legacyDeviceCARegistry(t *testing.T) ([]byte, string) {
	t.Helper()
	_, caPEM, key := deviceAdmissionTestCA(t, "Issuing CA")
	leaf := deviceLeafSignedBy(t, key, caPEM, "device")
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	data, err := json.Marshal(tenantca.TenantCARegistryFile{Tenants: []tenantca.TenantCAEntry{
		{TenantID: "tenant_acme", CAPEM: string(caPEM)},
		{TenantID: "tenant_northwind", CAPEM: string(leafPEM) + string(leafPEM)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return data, tenantca.CAAnchorKey(leaf)
}

// storedEntryFingerprints reads a saved registry document and returns the certificate fingerprints it holds
// for one organization, whether or not they admit anything.
func storedEntryFingerprints(t *testing.T, raw []byte, tenant string) map[string]bool {
	t.Helper()
	var doc tenantca.TenantCARegistryFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("saved registry is unreadable: %v", err)
	}
	out := map[string]bool{}
	for _, entry := range doc.Tenants {
		if entry.TenantID != tenant {
			continue
		}
		certs, err := tenantca.ParseCACertsPEM([]byte(entry.CAPEM))
		if err != nil {
			t.Fatal(err)
		}
		for _, cert := range certs {
			out[tenantca.CAAnchorKey(cert)] = true
		}
	}
	return out
}

func storedFileFingerprints(t *testing.T, path, tenant string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return storedEntryFingerprints(t, raw, tenant)
}

func TestFileDeviceCAExclusionSurvivesSaveRestartAndAuditRetry(t *testing.T) {
	raw, fp := legacyDeviceCARegistry(t)
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	auditDir := t.TempDir()
	open := func() (*tenantca.TenantCARegistry, *logs.Writer) {
		t.Helper()
		reg, err := tenantca.LoadTenantCARegistry(path)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := logs.NewWriter(auditDir)
		if err != nil {
			t.Fatal(err)
		}
		writer.SetTenantPartitionedFiles("audit.log.jsonl")
		return reg, writer
	}
	reg, writer := open()
	reg.SetExclusionAudit(deviceCAExclusionRecorder(context.Background(), nil, nil, testEvaluator()))
	// An audit that cannot be written refuses nothing, and the entry it is about stays in the saved document.
	if err := reg.Save(path); err != nil {
		t.Fatalf("an exclusion audit that could not be written refused the save: %v", err)
	}
	if !storedFileFingerprints(t, path, "tenant_northwind")[fp] {
		t.Fatal("the excluded entry was dropped before its audit was written")
	}
	mirror := &recordingAdminAuditOutboxDeadReader{insertErr: errors.New("outbox unavailable")}
	reg.SetExclusionAudit(deviceCAExclusionRecorder(context.Background(), writer, mirror, testEvaluator()))
	if err := reg.Save(path); err != nil {
		t.Fatalf("an outbox that refused the exclusion record refused the save: %v", err)
	}
	if !storedFileFingerprints(t, path, "tenant_northwind")[fp] {
		t.Fatal("the excluded entry was dropped although its audit delivery failed")
	}
	writer.Close()
	reg, writer = open()
	if !reg.HasStoredExclusions() {
		t.Fatal("the entry kept in the saved document was not found again after a restart")
	}
	mirror.insertErr = nil
	reg.SetExclusionAudit(deviceCAExclusionRecorder(context.Background(), writer, mirror, testEvaluator()))
	if err := reg.Save(path); err != nil {
		t.Fatal(err)
	}
	if storedFileFingerprints(t, path, "tenant_northwind")[fp] {
		t.Fatal("the excluded entry was kept after its audit was written")
	}
	writer.Close()
	reg, writer = open()
	defer writer.Close()
	if got := reg.Registrations(); len(got) != 1 || got["tenant_acme"] != 1 {
		t.Fatalf("restarted with anchors %v", got)
	}
	rows, err := writer.ReadJSONLForTenant("tenant_northwind", "audit.log.jsonl")
	if err != nil || len(rows) != 1 {
		t.Fatalf("excluded owner's audit rows=%v err=%v", rows, err)
	}
	row := rows[0]
	meta, _ := row["metadata"].(map[string]any)
	if row["event_type"] != "tenant_ca_entry_excluded" || meta["ca_sha256"] != fp || meta["reason_code"] != tenantca.CACodeNotACA {
		t.Fatalf("exclusion audit=%v", row)
	}
	rows, err = writer.ReadJSONLForTenant("tenant_acme", "audit.log.jsonl")
	if err != nil || len(rows) != 0 {
		t.Fatalf("other tenant's audit rows=%v err=%v", rows, err)
	}
}

func TestSharedCAAuthorRecordsLegacyExclusionOnOrdinaryRegistration(t *testing.T) {
	raw, fp := legacyDeviceCARegistry(t)
	out := &recordingAdminAuditOutboxDeadReader{}
	handler, _, _, _ := tenantCARoutesForTest(t, out)
	oldP, oldCP, oldTrust := tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs
	t.Cleanup(func() { tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = oldP, oldCP, oldTrust })
	store := &transactionalCAFixture{raw: raw}
	tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = store, true, nil
	for _, name := range []string{"First registration", "Second registration"} {
		_, cert := tenantCATestCA(t, name)
		res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas", map[string]string{"tenant_id": "tenant_acme", "ca_pem": string(cert)})
		if res.Code != http.StatusCreated {
			t.Fatalf("register: %d %s", res.Code, res.Body)
		}
	}
	reg, err := tenantca.RegistryFromSnapshot(store.raw)
	if err != nil {
		t.Fatal(err)
	}
	if owners := reg.Registrations(); len(owners) != 1 || owners["tenant_acme"] != 3 {
		t.Fatalf("committed owners=%v", owners)
	}
	found := 0
	for _, row := range out.insertedAudits {
		if row.EventType != "tenant_ca_entry_excluded" {
			continue
		}
		found++
		if row.TenantID != "tenant_northwind" || row.Metadata["ca_sha256"] != fp {
			t.Fatalf("exclusion recorded against wrong registration: %+v", row)
		}
	}
	if found != 1 {
		t.Fatalf("got %d exclusion events for two saves", found)
	}
}
