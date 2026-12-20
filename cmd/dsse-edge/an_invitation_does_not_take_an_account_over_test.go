package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
)

// Re-inviting an address reissues the link of an account that has not signed up yet. It must not reset the
// account of an administrator who has: that handed whoever clicked the colleague's account, password and
// authenticator blanked, with a new link in the clicker's hands.
func TestAnInvitationDoesNotTakeAnAccountOver(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	store := newLocalAdminCredentialStore("Lantern DSSE")
	email := "alice@corp.example.com"

	first, err := store.Invite(email, "tenant_lab_001", "adm_alice", []string{"admin"}, now)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	// Before the first sign-in the link may be reissued, as often as it is lost.
	second, err := store.Invite(email, "tenant_lab_001", "adm_alice", []string{"admin"}, now)
	if err != nil || second == first {
		t.Fatalf("reissuing a pending invitation: err=%v same=%t", err, second == first)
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
		t.Fatal(err)
	}

	for _, status := range []string{"", credentialStatusSuspended} {
		if status != "" {
			if _, err := store.SetStatus("tenant_lab_001", "adm_alice", status, now); err != nil {
				t.Fatalf("SetStatus %s: %v", status, err)
			}
		}
		if _, err := store.Invite(email, "tenant_lab_001", "adm_mallory", []string{"admin"}, now); !errors.Is(err, errCredentialAlreadyInUse) {
			t.Fatalf("inviting an account in use (status %q): err=%v, want errCredentialAlreadyInUse", status, err)
		}
	}
	if _, err := store.SetStatus("tenant_lab_001", "adm_alice", credentialStatusActive, now); err != nil {
		t.Fatal(err)
	}
	// Still Alice's: her password and authenticator still sign her in.
	loginAt := now.Add(totpPeriod * time.Second)
	if _, err := store.VerifyPassword(email, "a-strong-passphrase-123", loginAt); err != nil {
		t.Fatalf("the refused invitation changed the password: %v", err)
	}
	totp, _ := totpCodeForCounter(secret, uint64(loginAt.Unix())/totpPeriod)
	if _, err := store.VerifyTOTP(email, totp, loginAt); err != nil {
		t.Fatalf("the refused invitation changed the authenticator: %v", err)
	}
	// Removing the account and inviting the address again is the way a new link is given.
	if _, err := store.Delete("tenant_lab_001", "adm_alice", now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Invite(email, "tenant_lab_001", "adm_alice2", []string{"admin"}, now); err != nil {
		t.Fatalf("inviting a removed address: %v", err)
	}
}

// The route answers the refusal so the screen can say it in the reader's language: 409 with a code.
func TestTheInviteRouteRefusesAnAccountInUse(t *testing.T) {
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	adminAuth, rawTokensByRole := adminRBACMatrixAuthStore(t)
	credentials := newLocalAdminCredentialStore("Lantern DSSE")
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: connector.NewRegistry(), AdminAuth: adminAuth, LocalCredentials: credentials})
	invite := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/admin/admins/invite", strings.NewReader(`{"email":"bob@corp.example.com","roles":["admin"]}`))
		req.Header.Set("authorization", "Bearer "+rawTokensByRole["admin"])
		req.Header.Set("content-type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := invite(); rec.Code != http.StatusCreated {
		t.Fatalf("first invite: %d %s", rec.Code, rec.Body.String())
	}
	if rec := invite(); rec.Code != http.StatusCreated {
		t.Fatalf("reissuing before the first sign-in: %d %s", rec.Code, rec.Body.String())
	}
	credentials.mu.Lock()
	credentials.byEmail["bob@corp.example.com"].Status = credentialStatusActive
	credentials.mu.Unlock()
	rec := invite()
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusConflict || body["code"] != "account_in_use" {
		t.Fatalf("inviting an account in use: %d %s, want 409 account_in_use", rec.Code, rec.Body.String())
	}
}
