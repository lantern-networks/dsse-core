package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
)

// An administrator suspended before they signed in could be neither reactivated (no password, no authenticator)
// nor invited again (the account counted as in use): it could only be deleted and the address invited afresh.
// Such an account is now invited again, and the link it was first invited with stops working once it is suspended.
func TestASuspendedInvitationIsInvitedAgain(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	store := newLocalAdminCredentialStore("Lantern DSSE")
	const tenant, email = "tenant_lab_001", "carol@corp.example.com"

	first, err := store.Invite(email, tenant, "adm_carol", []string{"tenant_admin"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetStatus(tenant, "adm_carol", credentialStatusSuspended, now); err != nil {
		t.Fatalf("suspending an invitation: %v", err)
	}
	if accounts := store.List(tenant); len(accounts) != 1 || accounts[0].Activated || accounts[0].Status != credentialStatusSuspended {
		t.Fatalf("summary = %#v, want a suspended account that never completed activation", accounts)
	}

	// The suspension is the gate: the link it was invited with no longer sets a password or activates it.
	if _, err := store.ActivationEmail(first, now); err == nil {
		t.Fatal("the first link still opens the activation of a suspended account")
	}
	if err := store.SetActivationPassword(first, "a-strong-passphrase-123", now); err == nil {
		t.Fatal("the first link still sets the password of a suspended account")
	}

	// Inviting the address again issues a new link and makes the account pending again.
	second, err := store.Invite(email, tenant, "adm_other", []string{"tenant_admin"}, now)
	if err != nil {
		t.Fatalf("inviting a suspended account that never signed in: %v", err)
	}
	accounts := store.List(tenant)
	if len(accounts) != 1 || accounts[0].Status != credentialStatusPending || accounts[0].PrincipalID != "adm_carol" {
		t.Fatalf("after the new invitation: %#v, want the same person, pending", accounts)
	}
	if err := store.SetActivationPassword(second, "a-strong-passphrase-123", now); err != nil {
		t.Fatal(err)
	}
	secret, _, err := store.BeginTOTPEnrollment(second, now)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totpCodeForCounter(secret, uint64(now.Unix())/totpPeriod)
	if _, err := store.CompleteActivation(second, code, now); err != nil {
		t.Fatalf("activating with the new link: %v", err)
	}
	if accounts := store.List(tenant); len(accounts) != 1 || !accounts[0].Activated || accounts[0].Status != credentialStatusActive {
		t.Fatalf("after activation: %#v, want active and activated", accounts)
	}

	// Once activated, a suspended account is no longer invited again: that would hand it to whoever clicks.
	if _, err := store.SetStatus(tenant, "adm_carol", credentialStatusSuspended, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Invite(email, tenant, "adm_mallory", []string{"tenant_admin"}, now); !errors.Is(err, errCredentialAlreadyInUse) {
		t.Fatalf("inviting a suspended account that has signed in: err=%v, want errCredentialAlreadyInUse", err)
	}
}

// The route answers a new invitation for such an account with 201 and the invitation, like any reissue.
func TestTheInviteRouteInvitesASuspendedInvitationAgain(t *testing.T) {
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	adminAuth, rawTokensByRole := adminRBACMatrixAuthStore(t)
	credentials := newLocalAdminCredentialStore("Lantern DSSE")
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: connector.NewRegistry(), AdminAuth: adminAuth, LocalCredentials: credentials})
	invite := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/admin/admins/invite", strings.NewReader(`{"email":"dan@corp.example.com","roles":["admin"]}`))
		req.Header.Set("authorization", "Bearer "+rawTokensByRole["admin"])
		req.Header.Set("content-type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := invite(); rec.Code != http.StatusCreated {
		t.Fatalf("first invite: %d %s", rec.Code, rec.Body.String())
	}
	credentials.mu.Lock()
	principal := credentials.byEmail["dan@corp.example.com"].PrincipalID
	credentials.mu.Unlock()
	if _, err := credentials.SetStatus(adminAuthTestTenantID(t, credentials, "dan@corp.example.com"), principal, credentialStatusSuspended, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := invite(); rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"invitation"`) {
		t.Fatalf("inviting a suspended invitation again: %d %s, want 201 with the invitation", rec.Code, rec.Body.String())
	}
}

func adminAuthTestTenantID(t *testing.T, credentials *localAdminCredentialStore, email string) string {
	t.Helper()
	credentials.mu.Lock()
	defer credentials.mu.Unlock()
	return credentials.byEmail[email].TenantID
}
