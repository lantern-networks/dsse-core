package main

import (
	"context"
	"testing"
	"time"
)

// A token whose role is beyond its creator's current roles stops working; a session follows the current roles.
func TestATokenIsNeverMoreThanItsCreatorIsNow(t *testing.T) {
	now := time.Now().UTC()
	s := newLocalAdminCredentialStore("test")
	seedActiveAdminAccount(t, s, "creator@example.com", "tenant_lab_001", "creator", []string{"admin"}, now)
	auth := newAdminAuthStore()
	principal := principalFromCredential(s.byEmail["creator@example.com"], now)
	auth.UpsertPrincipal(principal)
	token := adminIdentity{TenantID: principal.TenantID, PrincipalID: principal.ID, AuthMethod: "admin_api_token", Roles: []string{"admin"}}
	auditor := adminIdentity{TenantID: principal.TenantID, PrincipalID: principal.ID, AuthMethod: "admin_api_token", Roles: []string{"auditor"}}
	if _, allowed, err := refreshManagedAdminIdentity(context.Background(), auth, s, token); err != nil || !allowed {
		t.Fatalf("a token within its creator's roles was refused: %v", err)
	}
	if _, err := s.SetRoles("tenant_lab_001", "creator", []string{"auditor"}, now); err != nil {
		t.Fatal(err)
	}
	if _, allowed, err := refreshManagedAdminIdentity(context.Background(), auth, s, token); err != nil || allowed {
		t.Fatal("an Administrator token kept working after its creator was made Auditor")
	}
	if _, allowed, err := refreshManagedAdminIdentity(context.Background(), auth, s, auditor); err != nil || !allowed {
		t.Fatalf("a token within the creator's new roles was refused: %v", err)
	}
	if _, err := s.SetRoles("tenant_lab_001", "creator", []string{"admin"}, now); err != nil {
		t.Fatal(err)
	}
	if _, allowed, err := refreshManagedAdminIdentity(context.Background(), auth, s, token); err != nil || !allowed {
		t.Fatal("the token did not work again once its creator regained the role")
	}
}
