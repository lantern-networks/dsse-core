package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 2026-12-06: "make the next CA" was sent to an Edge, which holds no interception authority; it checked the
// operator's time inside the organization first, and an Edge hears of a grant only with its configuration, so the
// press right after the grant ended in a refusal. Every write to an organization's interception authority is the
// control plane's, and an Edge that pulls its configuration says so before anything else - the answer the Console
// routes on, and the set ops/checks/cp_authored_routes_in_sync.sh compares with the Console's table.
func TestAConfigPullingEdgeSendsInterceptionAuthorityWritesToTheControlPlane(t *testing.T) {
	mux := http.NewServeMux()
	pass := func(_ string, next http.HandlerFunc) http.HandlerFunc { return next }
	const source = "https://admin.region-a.example.invalid"
	registerTenantInspectionCRLAdminRoutes(mux, pass, nil, source, nil)
	registerTenantInterceptionAuthorityAdminRoute(mux, pass, nil, nil, source, nil)
	for _, path := range []string{
		"/admin/tenant-interception-authority",
		"/admin/tenant-interception-authority/promote",
		"/admin/tenant-interception-authority/withdraw-incoming",
		"/admin/tenant-interception-authority/root-crl",
		"/admin/tenant-interception-authority/revoke-delegation",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"tenant_id":"tenant_example"}`)))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "control plane") {
			t.Fatalf("POST %s on a config-pulling Edge: %d %s, want 409 naming the control plane", path, rec.Code, rec.Body.String())
		}
	}
}

func TestTheControlPlaneItselfIsNotTurnedAway(t *testing.T) {
	mux := http.NewServeMux()
	pass := func(_ string, next http.HandlerFunc) http.HandlerFunc { return next }
	registerTenantInspectionCRLAdminRoutes(mux, pass, nil, "", nil)
	registerTenantInterceptionAuthorityAdminRoute(mux, pass, nil, nil, "", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/tenant-interception-authority/root-crl", strings.NewReader(`{}`)))
	if rec.Code == http.StatusConflict {
		t.Fatalf("a node that is not pulling its configuration refused as if it were: %s", rec.Body.String())
	}
}
