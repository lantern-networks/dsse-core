package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	assetcatalog "github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// A device enrolled in a customer's organization appears in that organization's "Groups and services", and in no
// other organization's (2026-12-14: only the node's own organization was mirrored).
func TestACustomersDevicesReachItsCatalog(t *testing.T) {
	const operatorTenant, customerTenant = "tenant_operator_001", "tenant_customer_001"
	ledger := enrolledinventory.NewLedger()
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := ledger.EnrollGroup("win-laptop-1", customerTenant, "", "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.EnrollGroup("mac-laptop-9", "tenant_other_002", "", "", now); err != nil {
		t.Fatal(err)
	}
	store := assetcatalog.NewStore()
	devices := newEnrolledCatalog(store, ledger)
	devices.bind(nil, nil, nil, nil)
	var synced []string
	sync := func(tenant string) {
		synced = append(synced, tenant)
		devices.follow(tenant)
	}
	mux := http.NewServeMux()
	passthrough := func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }
	registerAssetCatalogAdmin(mux, passthrough, store, sync, nil, "", nil, nil, nil)

	read := func(tenant string) []map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/admin/assets/endpoints", nil)
		req = req.WithContext(context.WithValue(req.Context(), adminIdentityContextKey{}, adminIdentity{TenantID: tenant}))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", tenant, rec.Code, rec.Body.String())
		}
		var rows []map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}

	rows := read(customerTenant)
	if len(rows) != 1 || rows[0]["identity"] != "win-laptop-1" || rows[0]["source"] != "enrolled" {
		t.Fatalf("the customer's catalog lists %v; want its one enrolled device", rows)
	}
	if got := read(operatorTenant); len(got) != 0 {
		t.Fatalf("the operator's catalog lists another organization's devices: %v", got)
	}
	if len(synced) != 2 || synced[0] != customerTenant || synced[1] != operatorTenant {
		t.Fatalf("the mirror ran for %v; want each read's own organization", synced)
	}
	if got := enrolledTenants(ledger); len(got) != 2 {
		t.Fatalf("the startup mirror would cover %v; want both organizations in the ledger", got)
	}
}
