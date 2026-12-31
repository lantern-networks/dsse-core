package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// The sign-in page shows its own words for a refusal that is not about the credential, and it knows which words by
// the code beside the server's sentence. Without the code the page can only show the sentence, which is English on
// a Japanese screen. An administrator of a suspended organization passes both factors and is then told why.
func TestASignInRefusedForTheOrganizationNamesItsReasonByCode(t *testing.T) {
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	adminAuth, rawTokensByRole := adminRBACMatrixAuthStore(t)
	tenants := newAdminTenantModelStore(model.PolicyBundle{}, time.Now().UTC())
	state := func(to string) {
		t.Helper()
		if _, err := tenants.Put(context.Background(), adminTenantModel{TenantID: "tenant_lab_001", DisplayName: "Lab", Status: to}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	state("active")
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: connector.NewRegistry(),
		AdminAuth: adminAuth, LocalCredentials: newLocalAdminCredentialStore("Lantern DSSE"), TenantModelStore: tenants})
	do := func(path, bearer, body string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if bearer != "" {
			req.Header.Set("authorization", "Bearer "+bearer)
		}
		req.Header.Set("content-type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var answer map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &answer)
		return rec.Code, answer
	}
	const email, password = "alice@corp.example.com", "a-strong-passphrase-123"
	code, answer := do("/admin/admins/invite", rawTokensByRole["admin"], `{"email":"`+email+`","roles":["admin"]}`)
	link, _ := answer["activation_link"].(string)
	if code != http.StatusCreated || !strings.Contains(link, "activate=") {
		t.Fatalf("the premise: an administrator is invited: HTTP %d %v", code, answer)
	}
	token := link[strings.Index(link, "activate=")+len("activate="):]
	if code, answer := do("/admin/activate/password", "", `{"token":"`+token+`","new_password":"`+password+`"}`); code != http.StatusOK {
		t.Fatalf("the premise: the password is set: HTTP %d %v", code, answer)
	}
	_, answer = do("/admin/activate/totp/begin", "", `{"token":"`+token+`"}`)
	secret, _ := answer["secret"].(string)
	now, _ := totpCodeForCounter(secret, uint64(time.Now().Unix())/totpPeriod)
	code, answer = do("/admin/activate/totp/complete", "", `{"token":"`+token+`","code":"`+now+`"}`)
	if code != http.StatusOK {
		t.Fatalf("the premise: the second factor is enrolled: HTTP %d %v", code, answer)
	}
	codes, _ := answer["recovery_codes"].([]any)
	if len(codes) < 2 {
		t.Fatalf("the premise: recovery codes are given: %v", answer)
	}
	signIn := func(recovery any) (int, map[string]any) {
		t.Helper()
		code, answer := do("/admin/login/password", "", `{"email":"`+email+`","password":"`+password+`"}`)
		challenge, _ := answer["challenge_token"].(string)
		if code != http.StatusOK || challenge == "" {
			t.Fatalf("the premise: the password is accepted: HTTP %d %v", code, answer)
		}
		return do("/admin/login/totp", "", `{"challenge_token":"`+challenge+`","code":"`+recovery.(string)+`"}`)
	}
	state("suspended")
	if code, answer := signIn(codes[0]); code != http.StatusForbidden || answer["code"] != "tenant_suspended" || !strings.Contains(answer["error"].(string), "suspended") {
		t.Errorf("a suspended organization's administrator was answered HTTP %d %v, not 403 with the code tenant_suspended beside the sentence", code, answer)
	}
	state("active")
	if code, answer := signIn(codes[1]); code != http.StatusCreated {
		t.Errorf("made active again, its administrator does not sign in: HTTP %d %v", code, answer)
	}
}
