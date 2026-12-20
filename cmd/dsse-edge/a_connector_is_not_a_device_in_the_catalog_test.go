package main

import (
	"encoding/json"
	"testing"
	"time"

	assetcatalog "github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// Found on the 2026-12-10 feature walk: the rule editor offered the site's connector as a source device. The
// catalog list is what the editor and the catalog screen read, so the list is where this is decided.
func TestTheCatalogDoesNotMirrorAConnectorAsADevice(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	ledger := enrolledinventory.NewLedger()
	for _, id := range []string{"laptop-finance-01", "conn-1899faeac85c"} {
		if _, err := ledger.Enroll(id, tenant, "", "2026-12-10T00:00:00Z"); err != nil {
			t.Fatalf("enrol %s: %v", id, err)
		}
	}
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-1899faeac85c", TenantID: tenant,
		Status: "active", PrivateBaseURL: "https://internal.invalid"}, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("register connector: %v", err)
	}
	assets := assetcatalog.NewStore()
	// Mirrored by an earlier release, before connectors were told apart: it stays, and says what it is.
	before := assets.SyncEnrolledEndpoints(tenant, []assetcatalog.EnrolledDevice{{Identity: "conn-old-site", Name: "conn-old-site"}}, time.Now())
	if len(before) != 1 {
		t.Fatalf("seed: %v", before)
	}
	oldConnector := model.ConnectorRegistration{ID: "conn-old-site", TenantID: tenant, Status: "active", PrivateBaseURL: "https://internal.invalid"}
	if _, err := registry.Register(oldConnector, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("register old connector: %v", err)
	}
	w, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: tenant, Writer: w, AdminAuth: newAdminAuthStore(),
		AssetStore: assets, EnrolledLedger: ledger, Registry: registry})

	r := doAdmin(t, h, "GET", "/admin/assets/endpoints", "")
	if r.Code != 200 {
		t.Fatalf("list: %d %s", r.Code, r.Body)
	}
	var got []struct {
		Identity  string `json:"identity"`
		Kind      string `json:"kind"`
		Connector bool   `json:"connector"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	seen := map[string]bool{}
	for _, e := range got {
		seen[e.Identity] = true
		switch e.Identity {
		case "laptop-finance-01":
			if e.Connector || e.Kind != assetcatalog.KindSteeredDevice {
				t.Fatalf("the laptop is a device: %+v", e)
			}
		case "conn-old-site":
			if !e.Connector {
				t.Fatalf("a connector mirrored earlier must say it is one: %+v", e)
			}
		}
	}
	if !seen["laptop-finance-01"] {
		t.Fatalf("the enrolled laptop is not in the catalog: %s", r.Body)
	}
	if seen["conn-1899faeac85c"] {
		t.Fatalf("the connector was mirrored into the catalog as a device: %s", r.Body)
	}
	if !seen["conn-old-site"] {
		t.Fatalf("a connector already in the catalog was taken away; a rule may name it: %s", r.Body)
	}
}
