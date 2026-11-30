package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	configversion "github.com/lantern-networks/dsse-core/configversion"
	"github.com/lantern-networks/dsse-core/model"
)

// Sixteenth and seventeenth reviews of 2026-11-20, P1: a certificate's history holds the private key it was served
// with, and the generic configuration history answered it to whoever could read the organization's configuration.
// A certificate's versions are kept by the node that serves it; the control plane's history takes and answers none.
func TestACertificatesHistoryIsNotConfiguration(t *testing.T) {
	ev := testEvaluator()
	tenant := ev.PolicyBundle.TenantID
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: tenant, TenantID: tenant, Roles: []string{"admin"}, Status: "active"})
	for token, scopes := range map[string][]string{
		"config-reader": {"admin.config.read"},
		"cert-reader":   {"admin.certs.read"},
		"cert-writer":   {"admin.certs.read", "admin.certs.write"},
	} {
		role := "admin"
		if token == "cert-writer" {
			role = "super_admin" // a served certificate is the deployment's: its write is the operator's
		}
		auth.UpsertAPIToken(adminAPIToken{ID: token, TenantID: tenant, TokenHash: adminTokenHash(token), Roles: []string{role},
			Scopes: scopes, CreatedByAdminPrincipalID: tenant, Status: "active", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	}
	store := configversion.NewMemoryStore()
	if _, err := store.Record(context.Background(), tenant, configversion.ResourceCertificate, "node", configversion.ActionUpsert, "x", "",
		certVersionSnapshot{CertPEM: "CERTIFICATE", KeyPEM: "SENTINEL PRIVATE KEY"}); err != nil {
		t.Fatal(err)
	}
	handler := newServerWithConfig(serverConfig{Evaluator: ev, AdminAuth: auth, OperatorTenantID: tenant, ConfigVersions: store})

	// The generic routes do not answer a certificate's versions, to anybody.
	for _, path := range []string{"/admin/config-versions/certificate/node", "/admin/config-versions/certificate/node/1"} {
		for _, token := range []string{"config-reader", "cert-writer"} {
			if rec := askAdmin(handler, token, http.MethodGet, path, ""); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "SENTINEL") {
				t.Errorf("%s answered %s a certificate's version: %d", path, token, rec.Code)
			}
		}
	}
	if rec := askAdmin(handler, "cert-writer", http.MethodPost, "/admin/config-versions",
		`{"resource_type":"certificate","resource_id":"node","payload":{}}`); rec.Code == http.StatusOK {
		t.Error("the generic route recorded a certificate's version")
	}
	// And there are no routes of a certificate's versions at the control plane: they are kept by the node that
	// serves it (seventeenth review of 2026-11-20).
	for _, path := range []string{"/admin/certificate-versions/node", "/admin/certificate-versions/node/1"} {
		if rec := askAdmin(handler, "cert-writer", http.MethodGet, path, ""); rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "SENTINEL") {
			t.Errorf("%s answered a certificate's version: %d", path, rec.Code)
		}
	}
}

// Sixteenth review of 2026-11-20, P2: the control plane is asked with the administrator's credential, the
// organization they act in, and over https only.
func TestAVersionIsAskedAsTheAdministratorAskedIt(t *testing.T) {
	var seen http.Header
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_ = json.NewEncoder(w).Encode(map[string]any{"versions": []any{}})
	}))
	defer cp.Close()
	asked := httptest.NewRequest(http.MethodGet, "/admin/swg/tenant-restriction/versions", nil)
	asked.Header.Set("x-admin-token", "the-administrators-token")
	asked.Header.Set("X-Operate-Tenant", "customer")
	client := &cpConfigVersionClient{url: cp.URL, client: cp.Client()}
	if _, err := client.List(asked, configversion.ResourceTenantRestriction, "x"); err != nil {
		t.Fatal(err)
	}
	if seen.Get("x-admin-token") != "the-administrators-token" || seen.Get("X-Operate-Tenant") != "customer" {
		t.Fatalf("the control plane was not asked as the administrator asked: token=%t tenant=%q",
			seen.Get("x-admin-token") != "", seen.Get("X-Operate-Tenant"))
	}
	// A bearer token, and a Console session with its CSRF token, are each sent as they came.
	bearer := httptest.NewRequest(http.MethodGet, "/admin/swg/tenant-restriction/versions", nil)
	bearer.Header.Set("Authorization", "Bearer the-administrators-bearer")
	if _, err := client.List(bearer, configversion.ResourceTenantRestriction, "x"); err != nil {
		t.Fatal(err)
	}
	if seen.Get("Authorization") != "Bearer the-administrators-bearer" {
		t.Fatal("a bearer token was not sent to the control plane")
	}
	console := httptest.NewRequest(http.MethodPost, "/admin/swg/tenant-restriction/versions", nil)
	console.AddCookie(&http.Cookie{Name: "admin_session", Value: "the-session"})
	console.Header.Set("x-csrf-token", "the-csrf")
	if _, err := client.List(console, configversion.ResourceTenantRestriction, "x"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seen.Get("Cookie"), "admin_session=the-session") || seen.Get("x-csrf-token") != "the-csrf" {
		t.Fatal("a Console session, or its CSRF token, was not sent to the control plane")
	}
	// Not over http.
	var plain int
	insecure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plain++ }))
	defer insecure.Close()
	if _, err := (&cpConfigVersionClient{url: insecure.URL, client: insecure.Client()}).List(asked, configversion.ResourceTenantRestriction, "x"); err == nil || plain != 0 {
		t.Fatalf("an administrator's credential was sent over http: %v (%d request(s))", err, plain)
	}
}

// Seventeenth review of 2026-11-20, P2: the history an Edge keeps at the control plane was answered to configuration's
// permission alone, so an administrator who may read tenant restrictions on the Edge was refused their history there.
// Each resource's history is its own permission's.
func TestAResourcesHistoryIsItsOwnPermissions(t *testing.T) {
	ev := testEvaluator()
	tenant := ev.PolicyBundle.TenantID
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: tenant, TenantID: tenant, Roles: []string{"admin"}, Status: "active"})
	for token, scopes := range map[string][]string{
		"swg-reader":    {"admin.swg.read"},
		"config-reader": {"admin.config.read"},
		"swg-writer":    {"admin.swg.write"},
	} {
		auth.UpsertAPIToken(adminAPIToken{ID: token, TenantID: tenant, TokenHash: adminTokenHash(token), Roles: []string{"admin"},
			Scopes: scopes, CreatedByAdminPrincipalID: tenant, Status: "active", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	}
	store := configversion.NewMemoryStore()
	for _, kind := range []string{configversion.ResourceTenantRestriction, configversion.ResourceEastWest, "something_else"} {
		if _, err := store.Record(context.Background(), tenant, kind, "x", configversion.ActionUpsert, "a", "", map[string]any{"v": 1}); err != nil {
			t.Fatal(err)
		}
	}
	handler := newServerWithConfig(serverConfig{Evaluator: ev, AdminAuth: auth, OperatorTenantID: tenant, ConfigVersions: store})
	for _, c := range []struct {
		token, method, path, body string
		want                      int
	}{
		{"swg-reader", http.MethodGet, "/admin/config-versions/tenant_restriction/x", "", http.StatusOK},
		{"swg-reader", http.MethodGet, "/admin/config-versions/tenant_restriction/x/1", "", http.StatusOK},
		{"swg-reader", http.MethodGet, "/admin/config-versions/east_west/x", "", http.StatusForbidden},
		{"swg-reader", http.MethodGet, "/admin/config-versions/something_else/x", "", http.StatusForbidden},
		{"config-reader", http.MethodGet, "/admin/config-versions/something_else/x", "", http.StatusOK},
		{"config-reader", http.MethodGet, "/admin/config-versions/tenant_restriction/x", "", http.StatusForbidden},
		{"swg-writer", http.MethodPost, "/admin/config-versions", `{"resource_type":"tenant_restriction","resource_id":"x","payload":{}}`, http.StatusOK},
		{"swg-writer", http.MethodPost, "/admin/config-versions", `{"resource_type":"east_west","resource_id":"x","payload":{}}`, http.StatusForbidden},
	} {
		if rec := askAdmin(handler, c.token, c.method, c.path, c.body); rec.Code != c.want {
			t.Errorf("%s %s %s: %d, want %d: %s", c.token, c.method, c.path, rec.Code, c.want, rec.Body)
		}
	}
}

// Seventeenth review of 2026-11-20, P1: a certificate file may hold its key too, and what was kept of it was listed
// as it was stored. A version keeps the certificates of the file and nothing else, and its key apart.
func TestAVersionKeepsTheCertificatesAndNothingElse(t *testing.T) {
	cert, key := rotationRecoveryPair(t, 7)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "node.crt")
	no, err := retainCertificate(certFile, "node", []byte(cert+key), []byte(key), "admin", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	kept, ok, err := retainedCertificateVersion(certFile, "node", no)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if strings.Contains(kept.CertPEM, "PRIVATE KEY") || !strings.Contains(kept.CertPEM, "CERTIFICATE") || kept.KeyPEM != key {
		t.Fatal("a version kept what the certificate file held besides its certificates, or lost the key")
	}
	listed, err := listRetainedCertificates(certFile, "node")
	if err != nil || len(listed) != 1 || listed[0].FingerprintSHA256 == "" {
		t.Fatalf("the version is not listed: %v %v", listed, err)
	}
	raw, _ := json.Marshal(listed)
	if strings.Contains(string(raw), "BEGIN") {
		t.Fatal("a listed version carries PEM")
	}
}

// Eighteenth review of 2026-11-20, P2-10: an operator acting inside an organization that delegated to it changed the
// organization's tenant restrictions, and the history of that change was refused — checked against the operator's own
// roles and scopes beside the gate. Each history request passes the gate itself for its resource's permission, and the
// delegation answers it there as it does on the resource's own routes; an organization that did not delegate is not.
func TestAnOperatorActingByDelegationKeepsTheHistoryItWrites(t *testing.T) {
	const operator, delegated, undelegated, token = "tenant_lab_001", "customer-delegated", "customer-not-delegated", "an-operators-token"
	now := time.Now()
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "op", TenantID: operator, Roles: []string{"super_admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: "op-token", TokenHash: adminTokenHash(token), CreatedByAdminPrincipalID: "op", TenantID: operator,
		Roles: []string{"super_admin"}, Scopes: []string{"*"}, Status: "active", ExpiresAt: now.Add(time.Hour).UTC().Format(time.RFC3339)})
	tenants := newAdminTenantModelStore(model.PolicyBundle{}, now)
	for id, managed := range map[string]bool{delegated: true, undelegated: false} {
		if _, err := tenants.Put(context.Background(), adminTenantModel{TenantID: id, Status: "active", OperatorManaged: managed}, now); err != nil {
			t.Fatal(err)
		}
	}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: auth, OperatorTenantID: operator,
		TenantModelStore: tenants, ConfigVersions: configversion.NewMemoryStore()})
	record := func(tenant string) int {
		code, _ := operatorEnvelopeCall(t, handler, token, http.MethodPost, "/admin/config-versions", tenant,
			map[string]any{"resource_type": configversion.ResourceTenantRestriction, "resource_id": tenant, "payload": map[string]any{}})
		return code
	}
	if code := record(delegated); code != http.StatusOK {
		t.Fatalf("the history of a change made by delegation was refused: %d", code)
	}
	if code := record(undelegated); code == http.StatusOK {
		t.Fatal("the history of an organization that did not delegate was written by the operator")
	}
}
