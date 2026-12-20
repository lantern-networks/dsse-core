package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

func scopeRequest(tenant string, operateHeader string, roles ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/admin/pki/certificates", nil)
	if operateHeader != "" {
		r.Header.Set("X-Operate-Tenant", operateHeader)
	}
	if len(roles) == 0 {
		roles = []string{"admin"}
	}
	return requestWithAdminIdentity(r, adminIdentity{
		PrincipalID: "adm_probe", TenantID: tenant, Roles: roles, AuthMethod: "admin_session",
	})
}

func TestEffectivePolicyReadRequiresTheSelectedTenantsDelegation(t *testing.T) {
	const operator, managed, independent, retired = "tenant_operator", "tenant_managed", "tenant_independent", "tenant_retired"
	now := time.Now()
	auth := newAdminAuthStore()
	for _, tenant := range []string{operator, independent} {
		role := "admin"
		if tenant == operator {
			role = "owner"
		}
		auth.UpsertPrincipal(adminPrincipal{ID: tenant, TenantID: tenant, Roles: []string{role}, Status: "active"})
		auth.UpsertAPIToken(adminAPIToken{ID: tenant, TokenHash: adminTokenHash(tenant + "-token"), CreatedByAdminPrincipalID: tenant,
			TenantID: tenant, Roles: []string{role}, Scopes: []string{"*"}, Status: "active", ExpiresAt: now.Add(time.Hour).UTC().Format(time.RFC3339)})
	}
	eval := decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: operator}}
	tenants := newAdminTenantModelStore(eval.PolicyBundle, now)
	for _, tenant := range []string{operator, managed, independent, retired} {
		if tenant != retired {
			if _, err := tenants.Put(context.Background(), adminTenantModel{TenantID: tenant, Status: "active", OperatorManaged: tenant == managed}, now); err != nil {
				t.Fatal(err)
			}
		}
		eval.Policies = append(eval.Policies, model.Policy{ID: "pol_" + tenant, TenantID: tenant, Status: "active",
			Priority: 100, Conditions: map[string]any{"sni": "example.org"}, Action: model.PolicyAction{Decision: "allow"}})
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := newServerWithConfig(serverConfig{Evaluator: eval, AdminAuth: auth, TenantModelStore: tenants, OperatorTenantID: operator, LabMode: boolPtr(false), Writer: writer})
	for _, path := range []string{"/admin/effective-policy?destination=example.org", "/admin/effective-policies", "/admin/egress-effective-rules", "/admin/state", "/admin/policies", "/admin/rules?plane=egress"} {
		t.Run(path, func(t *testing.T) {
			for _, tc := range []struct {
				caller, selected, visible string
				status                    int
			}{
				{operator, "", operator, http.StatusOK},
				{operator, managed, managed, http.StatusOK},
				{operator, independent, "", http.StatusForbidden},
				{operator, retired, "", http.StatusForbidden},
				{independent, "", independent, http.StatusOK},
			} {
				code, body := operatorEnvelopeCall(t, handler, tc.caller+"-token", http.MethodGet, path, tc.selected, nil)
				if code != tc.status {
					t.Fatalf("caller %s selected %q: got HTTP %d, want %d: %s", tc.caller, tc.selected, code, tc.status, body)
				}
				// /admin/rules lists authored rules, not the seeded base policies.
				if path == "/admin/rules?plane=egress" {
					continue
				}
				for _, tenant := range []string{operator, managed, independent, retired} {
					if strings.Contains(body, "pol_"+tenant) != (tenant == tc.visible) {
						t.Fatalf("caller %s selected %q: unexpected visibility of %s", tc.caller, tc.selected, tenant)
					}
				}
			}
		})
	}
	code, _ := operatorEnvelopeCall(t, handler, operator+"-token", http.MethodGet, "/admin/policies/pol_"+retired, retired, nil)
	if code != http.StatusForbidden {
		t.Fatalf("policy detail for an unregistered tenant returned HTTP %d", code)
	}
}

func TestEffectivePolicyIncludesSharedRulesWithoutAnOwner(t *testing.T) {
	eval := decision.Evaluator{Policies: []model.Policy{{ID: "shared"}, {ID: "customer", TenantID: "tenant_customer"}}}
	for _, tenant := range []string{"", "tenant_other"} {
		scoped := evaluatorForCaller(eval, scopeRequest(tenant, ""))
		if len(scoped.Policies) != 1 || scoped.Policies[0].ID != "shared" {
			t.Fatalf("tenant %q: expected only the shared policy, got %+v", tenant, scoped.Policies)
		}
	}
}

// ★★ TWO ROUTES ON ONE SCREEN DISAGREED ABOUT WHO THE ANSWER WAS ABOUT (2026-08-17, found by onboarding a new
// organization through the Console). An operator ENTERED "Contoso Ltd" — the banner said so — and
// GET /admin/state answered about Contoso while GET /admin/pki/certificates answered about the whole node, so
// Contoso's certificate screen said connections are verified with "Northwind Device Issuing CA 2028
// (tenant_northwind)" and warned in red about another organization's device.
//
// Entering an organization is a mode with a banner attached. It decides what the operator is SHOWN, not only
// what they act on.
func TestAnAnswerIsAboutTheOrganizationTheRequestNames(t *testing.T) {
	declareOperatorTenantForTest(t, "tenant_operator_001")
	// A customer administrator: their own organization, and a header they may not use changes nothing.
	if tenant, whole := adminAnswerScope(scopeRequest("tenant_northwind", "")); tenant != "tenant_northwind" || whole {
		t.Fatalf("a customer gets their own organization, got %q whole=%v", tenant, whole)
	}

	// An operator who has not entered one is asking about the deployment.
	if tenant, whole := adminAnswerScope(scopeRequest("tenant_operator_001", "", "owner")); !whole {
		t.Fatalf("an operator outside any organization asks about the deployment, got %q whole=%v", tenant, whole)
	}

	// An operator who HAS entered one gets that organization — the defect this exists to fix.
	tenant, whole := adminAnswerScope(scopeRequest("tenant_operator_001", "tenant_contoso_ltd", "owner"))
	if whole || tenant != "tenant_contoso_ltd" {
		t.Fatalf("inside an organization the answer must be about it, got %q whole=%v", tenant, whole)
	}
}
