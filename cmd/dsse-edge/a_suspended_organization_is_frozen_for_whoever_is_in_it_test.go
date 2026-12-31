package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// Suspending an organization freezes its administration. It was asked at sign-in and nowhere else: an administrator
// who was signed in went on, an API token went on working, and a token made after the suspension outlived it. The
// organization a session or a token belongs to is asked on every request. Another organization's administrators,
// and the operator's own organization, are not frozen, and making the organization active again lifts it.
func TestASuspendedOrganizationIsFrozenForWhoeverIsInIt(t *testing.T) {
	const operator, suspended, other = "tenant_lab_001", "tenant_northwind", "tenant_acme"
	now := time.Now().UTC()
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	auth := newAdminAuthStore()
	for raw, tenant := range map[string]string{"the-operator": operator, "northwinds-admin": suspended, "acmes-admin": other} {
		roles := []string{"admin"}
		if tenant == operator {
			roles = []string{"admin", "super_admin"}
		}
		auth.UpsertPrincipal(adminPrincipal{ID: "adm_" + raw, TenantID: tenant, Subject: "sub_" + raw, Email: raw + "@example.invalid",
			Roles: roles, IDPID: "keycloak_lab", Status: "active", CreatedAt: now.Add(-time.Hour).Format(time.RFC3339)})
		auth.UpsertAPIToken(adminAPIToken{ID: "tok_" + raw, TenantID: tenant, Name: raw, TokenHash: adminTokenHash(raw),
			Roles: roles, Scopes: []string{"*"}, CreatedByAdminPrincipalID: "adm_" + raw,
			CreatedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Status: "active"})
		// And signed in, before anything is suspended.
		auth.UpsertSession(adminSession{ID: "session-of-" + raw, TenantID: tenant, AdminPrincipalID: "adm_" + raw, Roles: roles,
			Status: "active", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)})
	}
	// An auditor of the same organization, signed in: a role that may not read what the Console's banner asks for.
	auth.UpsertPrincipal(adminPrincipal{ID: "adm_northwinds-auditor", TenantID: suspended, Subject: "sub_northwinds-auditor", Email: "northwinds-auditor@example.invalid",
		Roles: []string{"auditor"}, IDPID: "keycloak_lab", Status: "active", CreatedAt: now.Add(-time.Hour).Format(time.RFC3339)})
	auth.UpsertSession(adminSession{ID: "session-of-northwinds-auditor", TenantID: suspended, AdminPrincipalID: "adm_northwinds-auditor", Roles: []string{"auditor"},
		Status: "active", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)})
	tenants := newAdminTenantModelStore(model.PolicyBundle{}, now)
	status := func(tenant, to string) {
		t.Helper()
		if _, err := tenants.Put(context.Background(), adminTenantModel{TenantID: tenant, DisplayName: tenant, Status: to}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for _, tenant := range []string{operator, suspended, other} {
		status(tenant, "active")
	}
	registry := &registryThatMayNotBeRead{adminTenantModelAdminStore: tenants}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: connector.NewRegistry(),
		AdminAuth: auth, TenantModelStore: registry, OperatorTenantID: operator, EnrolledLedger: enrolledinventory.NewLedger()})
	reads := func(bearer string) (int, string) {
		t.Helper()
		return operatorEnvelopeCall(t, handler, bearer, http.MethodGet, "/admin/rules", "", nil)
	}
	signedIn := func(who, method, path string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: "session-of-" + who})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	for _, who := range []string{"the-operator", "northwinds-admin", "acmes-admin"} {
		if code, body := reads(who); code != http.StatusOK {
			t.Fatalf("the premise: %s reads its rules: HTTP %d %s", who, code, body)
		}
		if code, body := signedIn(who, http.MethodGet, "/admin/rules"); code != http.StatusOK {
			t.Fatalf("the premise: %s, signed in, reads its rules: HTTP %d %s", who, code, body)
		}
	}
	for _, state := range []string{"suspended", "archived"} {
		status(suspended, state)
		code, body := reads("northwinds-admin")
		if code != http.StatusForbidden || !strings.Contains(body, "suspended") {
			t.Errorf("%s: an administrator already in the organization went on: HTTP %d %s", state, code, body)
		}
		if code, body := operatorEnvelopeCall(t, handler, "northwinds-admin", http.MethodPost, "/admin/device-groups", "", map[string]any{"name": "made while " + state}); code != http.StatusForbidden {
			t.Errorf("%s: an administrator already in the organization changed it: HTTP %d %s", state, code, body)
		}
		// The session opened before the suspension, which was good for hours yet.
		if code, body := signedIn("northwinds-admin", http.MethodGet, "/admin/rules"); code != http.StatusForbidden || !strings.Contains(body, "suspended") {
			t.Errorf("%s: an administrator who was signed in went on: HTTP %d %s", state, code, body)
		} else if !strings.Contains(body, `"code":"tenant_suspended"`) {
			// The Console says why in its own language, and knows it by this code.
			t.Errorf("%s: the refusal does not name its reason by code: %s", state, body)
		}
		// The suspension is answered before the role is asked: the Console tells "suspended" from "active, and this
		// role may not" by which of the two a refusal is, and takes its notice away on the second.
		if code, body := signedIn("northwinds-auditor", http.MethodGet, "/admin/east-west"); code != http.StatusForbidden || !strings.Contains(body, `"code":"tenant_suspended"`) {
			t.Errorf("%s: a request the role may not make was not answered with the suspension: HTTP %d %s", state, code, body)
		}
		// Signing out is not frozen.
		if code, body := signedIn("northwinds-admin", http.MethodGet, "/admin/csrf"); strings.Contains(body, "suspended") {
			t.Errorf("%s: the routes that sign out are frozen too: HTTP %d %s", state, code, body)
		}
		for _, who := range []string{"the-operator", "acmes-admin"} {
			if code, body := reads(who); code != http.StatusOK {
				t.Errorf("%s: %s was frozen with it: HTTP %d %s", state, who, code, body)
			}
			if code, body := signedIn(who, http.MethodGet, "/admin/rules"); code != http.StatusOK {
				t.Errorf("%s: %s, signed in, was frozen with it: HTTP %d %s", state, who, code, body)
			}
		}
	}
	// ★ A STATE THAT CANNOT BE READ IS NOT "ACTIVE". While the registry cannot be read, the suspended organization's
	// session and token are not carried through — and neither is anybody's whose state is unknown; the operator,
	// who is not asked the question, goes on.
	registry.unreadable = true
	for name, ask := range map[string]func() (int, string){
		"the suspended organization's token":   func() (int, string) { return reads("northwinds-admin") },
		"the suspended organization's session": func() (int, string) { return signedIn("northwinds-admin", http.MethodGet, "/admin/rules") },
		"a change with its token": func() (int, string) {
			return operatorEnvelopeCall(t, handler, "northwinds-admin", http.MethodPost, "/admin/device-groups", "", map[string]any{"name": "made while unreadable"})
		},
		"another organization's token": func() (int, string) { return reads("acmes-admin") },
	} {
		if code, body := ask(); code != http.StatusServiceUnavailable || !strings.Contains(body, "could not be read") {
			t.Errorf("the registry cannot be read, %s: HTTP %d %s", name, code, body)
		}
	}
	if code, body := reads("the-operator"); code != http.StatusOK {
		t.Errorf("the registry cannot be read, and the operator was stopped by a question that is not asked of it: HTTP %d %s", code, body)
	}
	registry.unreadable = false
	// The operator's own organization holds the way back, and is not frozen by a status.
	status(operator, "suspended")
	if code, body := reads("the-operator"); code != http.StatusOK {
		t.Errorf("the operator's own organization was frozen: HTTP %d %s", code, body)
	}
	status(operator, "active")
	status(suspended, "active")
	if code, body := reads("northwinds-admin"); code != http.StatusOK {
		t.Errorf("made active again, the organization's administrator is still refused: HTTP %d %s", code, body)
	}
	if code, body := signedIn("northwinds-auditor", http.MethodGet, "/admin/east-west"); code != http.StatusForbidden || strings.Contains(body, "tenant_suspended") {
		t.Errorf("made active again, a request the role may not make is not refused for the role alone: HTTP %d %s", code, body)
	}
	if code, body := signedIn("northwinds-admin", http.MethodGet, "/admin/rules"); code != http.StatusOK {
		t.Errorf("made active again, the organization's signed-in administrator is still refused: HTTP %d %s", code, body)
	}
	// Nothing a refused request asked for was done.
	code, body := operatorEnvelopeCall(t, handler, "northwinds-admin", http.MethodGet, "/admin/device-groups", "", nil)
	if code != http.StatusOK || strings.Contains(body, "made while") {
		t.Errorf("a request that was refused was carried out all the same: HTTP %d %s", code, body)
	}
}

// registryThatMayNotBeRead is a tenant registry whose reads fail while unreadable is set, as a database that cannot
// be reached fails them.
type registryThatMayNotBeRead struct {
	adminTenantModelAdminStore
	unreadable bool
}

func (r *registryThatMayNotBeRead) Get(ctx context.Context, tenantID string) (adminTenantModel, error) {
	if r.unreadable {
		return adminTenantModel{}, errors.New("the registry cannot be reached")
	}
	return r.adminTenantModelAdminStore.Get(ctx, tenantID)
}
