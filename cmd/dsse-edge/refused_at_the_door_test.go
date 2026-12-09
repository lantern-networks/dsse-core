package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A device refused at the door because nothing enrols it — after a restore, every device enrolled after the
// backup — is recorded, travels to the control plane, and is listed for its organization until it is enrolled.
func TestADeviceRefusedAtTheDoorIsRecordedForItsAdministrator(t *testing.T) {
	saved := refusedAtTheDoor
	refusedAtTheDoor = &refusedDevices{by: map[string]refusedDevice{}}
	t.Cleanup(func() { refusedAtTheDoor = saved })

	cfg := admissionTLSConfig(t, "mac-dev-1")
	if err := cfg.VerifyConnection(csWithCN("mac-dev-1")); err != nil {
		t.Fatal(err)
	}
	if err := cfg.VerifyConnection(csWithCN("enrolled-after-the-backup")); err == nil {
		t.Fatal("a device nothing enrols was admitted")
	}
	got := refusedAtTheDoor.snapshot()
	if len(got) != 1 || got[0].Identity != "enrolled-after-the-backup" || got[0].IssuedAt == "" || got[0].LastRefusedAt == "" {
		t.Fatalf("the refusal was recorded as %+v", got)
	}

	// On the control plane: a shipped refusal is folded in, and an older one does not replace a newer one.
	cp := &refusedDevices{by: map[string]refusedDevice{}}
	refusedAtTheDoor = cp
	newer := refusedDevice{Identity: "laptop-7", TenantID: "tenant_a", IssuedAt: "2026-12-01T05:00:00Z", LastRefusedAt: "2026-12-02T10:00:00Z"}
	older := newer
	older.LastRefusedAt = "2026-12-02T09:00:00Z"
	for _, d := range []refusedDevice{newer, older} {
		body, _ := json.Marshal(d)
		recordShippedRefusedDevice(refusedDeviceStream, body)
	}
	recordShippedRefusedDevice("access.log.jsonl", []byte(`{"identity":"not-a-refusal","tenant_id":"tenant_a"}`))
	for _, d := range cp.snapshot() {
		if d.Identity == "not-a-refusal" {
			t.Fatal("a record of another stream was taken for a refusal")
		}
	}
	if list := cp.forTenant("tenant_a", nil); len(list) != 1 || list[0].LastRefusedAt != newer.LastRefusedAt {
		t.Fatalf("the control plane holds %+v", list)
	}
	if list := cp.forTenant("tenant_b", nil); len(list) != 0 {
		t.Fatal("another organization's refused device was listed")
	}
	// Once it is enrolled again it is no longer listed.
	if list := cp.forTenant("tenant_a", func(id string) bool { return id == "laptop-7" }); len(list) != 0 {
		t.Fatal("a device enrolled again is still listed as refused")
	}
}

func TestTheRefusedDevicesRouteAnswersForTheAdministratorsOrganization(t *testing.T) {
	saved := refusedAtTheDoor
	refusedAtTheDoor = &refusedDevices{by: map[string]refusedDevice{}}
	t.Cleanup(func() { refusedAtTheDoor = saved })
	refusedAtTheDoor.adopt(refusedDevice{Identity: "laptop-7", TenantID: "tenant_default", IssuedAt: "2026-12-01T05:00:00Z", LastRefusedAt: time.Now().UTC().Format(time.RFC3339)})
	refusedAtTheDoor.adopt(refusedDevice{Identity: "other", TenantID: "tenant_other", IssuedAt: "2026-12-01T05:00:00Z", LastRefusedAt: time.Now().UTC().Format(time.RFC3339)})
	mux := http.NewServeMux()
	passThrough := func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }
	registerRefusedDevicesRoute(mux, passThrough, serverConfig{})
	rec := httptest.NewRecorder()
	asAdministrator := requestWithAdminIdentity(httptest.NewRequest(http.MethodGet, "/admin/refused-devices", nil),
		adminIdentity{PrincipalID: "admin-1", TenantID: "tenant_default", Roles: []string{"admin"}})
	mux.ServeHTTP(rec, asAdministrator)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "laptop-7") || strings.Contains(rec.Body.String(), `"other"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	// Nobody named: refused, never the devices nobody could place.
	refusedAtTheDoor.adopt(refusedDevice{Identity: "unplaced", IssuedAt: "2026-12-01T05:00:00Z", LastRefusedAt: time.Now().UTC().Format(time.RFC3339)})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/refused-devices", nil))
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "unplaced") {
		t.Fatalf("a request naming no organization got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRefusedDevicesTravelWithTheShippedStreams(t *testing.T) {
	found := false
	for _, s := range defaultAuditShipStreams {
		if s == refusedDeviceStream {
			found = true
		}
	}
	if !found {
		t.Fatal("refused devices are not shipped to the control plane")
	}
	raw := interceptionSourceForTest(t, "audit_ingest_receiver.go")
	if !strings.Contains(raw, "recordShippedRefusedDevice(stream, body)") {
		t.Fatal("the control plane does not fold shipped refusals in")
	}
	// Once shortly after start and then every minute, like the certificate facts beside them.
	if strings.Count(interceptionSourceForTest(t, "device_certificate_fact_ship.go"), "reshipRefusedDevices()") < 2 {
		t.Fatal("refusals are not shipped again after a start and every minute, so a control plane that restarted would not know them")
	}
}
