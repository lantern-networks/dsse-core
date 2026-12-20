package main

import (
	"context"
	"testing"
	"time"
)

// An operator who mints a token inside a customer's organization stays a principal of the operator's own
// organization. The token authenticates, acts in the customer's organization, and still stops when its creator
// is suspended or no longer holds the token's role.
func TestAnOperatorsTokenForACustomerAuthenticates(t *testing.T) {
	now := time.Now().UTC()
	const operatorTenant, customerTenant = "tenant_operator_001", "tenant_customer_001"
	credentials := newLocalAdminCredentialStore("test")
	seedActiveAdminAccount(t, credentials, "operator@example.com", operatorTenant, "operator", []string{"admin"}, now)
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(principalFromCredential(credentials.byEmail["operator@example.com"], now))
	_, raw, err := auth.CreateAPIToken(adminAPITokenCreateRequest{Name: "people import", Roles: []string{"admin"}}, customerTenant, "operator", now)
	if err != nil {
		t.Fatal(err)
	}
	authenticate := func() (adminIdentity, bool) {
		identity, ok, err := auth.LookupAPITokenAdminIdentity(context.Background(), raw, "", now)
		if err != nil || !ok {
			t.Fatalf("the token store did not resolve the token: ok=%v err=%v", ok, err)
		}
		refreshed, allowed, err := refreshManagedAdminIdentity(context.Background(), auth, credentials, identity)
		if err != nil {
			t.Fatal(err)
		}
		return refreshed, allowed
	}

	identity, allowed := authenticate()
	if !allowed {
		t.Fatal("an operator's token for a customer was refused although its creator is active and holds the role")
	}
	if identity.TenantID != customerTenant || identity.PrincipalTenantID != operatorTenant {
		t.Fatalf("the token acts in %q for a principal of %q; want %q for %q", identity.TenantID, identity.PrincipalTenantID, customerTenant, operatorTenant)
	}

	if _, err := credentials.SetRoles(operatorTenant, "operator", []string{"auditor"}, now); err != nil {
		t.Fatal(err)
	}
	if _, allowed := authenticate(); allowed {
		t.Fatal("an Administrator token kept working after its creator was made Auditor")
	}
	if _, err := credentials.SetRoles(operatorTenant, "operator", []string{"admin"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := credentials.SetStatus(operatorTenant, "operator", credentialStatusSuspended, now); err != nil {
		t.Fatal(err)
	}
	if _, allowed := authenticate(); allowed {
		t.Fatal("the token kept working after its creator was suspended")
	}
}
