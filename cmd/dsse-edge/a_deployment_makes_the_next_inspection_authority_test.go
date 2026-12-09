package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/logs"
)

// An organization whose inspection authority this deployment made can ask it to make the next one. The next one
// is staged beside the one in force — never switched by the asking — and it is asked for by name: an empty
// request alone is still refused, and so is a second while one is staged.
func TestADeploymentMakesTheNextInspectionAuthorityStaged(t *testing.T) {
	now := time.Now().UTC()
	tenant := testEvaluator().PolicyBundle.TenantID
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "next_admin", TenantID: tenant, Roles: []string{"admin", "super_admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: "next_token", TenantID: tenant, TokenHash: adminTokenHash(testTenantCABearer), Roles: []string{"admin", "super_admin"}, Scopes: []string{"*"}, CreatedByAdminPrincipalID: "next_admin", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Status: "active"})
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	authority := newTenantInterceptionAuthority(nil, func([]byte) error { return nil }, nil)
	tenants := newOperatorAwareAdminTenantModelStore(testEvaluator().PolicyBundle, now, "", tenant)
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, AdminAuth: auth, OperatorTenantID: tenant, TenantModelStore: tenants, TenantInterceptionAuthority: authority})
	ask := func(body map[string]any, want int) map[string]any {
		t.Helper()
		res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-interception-authority", body)
		if res.Code != want {
			t.Fatalf("status=%d want=%d body=%s", res.Code, want, res.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(res.Body.Bytes(), &out)
		return out
	}

	first := ask(map[string]any{}, http.StatusOK)
	if first["minted"] != true || first["staged"] != false {
		t.Fatalf("the first authority is made and in force at once: %v", first)
	}
	inForce, ok := authority.Row(tenant)
	if !ok {
		t.Fatal("no authority after the first was made")
	}

	// An empty request over an authority that exists is not a request for a replacement.
	refused := ask(map[string]any{}, http.StatusConflict)
	if !strings.Contains(refused["error"].(string), "make_next") {
		t.Fatalf("the refusal does not name the way to the next authority: %v", refused["error"])
	}
	if authority.IsStaged(tenant) {
		t.Fatal("an empty request staged a replacement")
	}

	next := ask(map[string]any{"make_next": true}, http.StatusOK)
	if next["minted"] != true || next["staged"] != true {
		t.Fatalf("the next authority is made and staged: %v", next)
	}
	after, _ := authority.Row(tenant)
	if after.IssuingCertPEM != inForce.IssuingCertPEM || after.RootPEM != inForce.RootPEM {
		t.Fatal("asking for the next authority changed the one in force")
	}
	if after.Incoming == nil || after.Incoming.RootPEM == inForce.RootPEM {
		t.Fatal("the next authority is not staged under a root of its own")
	}
	if next["root_pem"] != after.Incoming.RootPEM {
		t.Fatal("the answer does not hand back the root that was staged")
	}
	was, _ := summarizeCertificatePEM(inForce.RootPEM)
	incoming, _ := summarizeCertificatePEM(after.Incoming.RootPEM)
	if was.Subject == incoming.Subject {
		t.Fatalf("the two roots cannot be told apart by name: %q", was.Subject)
	}
	// To the minute, not the month (E10 of 2026-12-05): two next roots made in one month read the same.
	if day := time.Now().UTC().Format("2006-01-02"); !strings.Contains(incoming.Subject, day) || !strings.Contains(incoming.Subject, " UTC") {
		t.Fatalf("the next root's name does not say the day and time it was made: %q", incoming.Subject)
	}

	// A device configuration carries the root in force until the switch, and the answer does not say otherwise.
	if said, _ := next["distribute"].(string); !strings.Contains(said, "only once it is promoted") {
		t.Fatalf("the answer does not say a device configuration carries the new root only after the switch: %q", said)
	}
	// And the root devices are waited for is handed over where the waiting is shown.
	read := doTenantCARequest(t, handler, http.MethodGet, "/admin/tenant-interception-authority", nil)
	var shown map[string]any
	_ = json.Unmarshal(read.Body.Bytes(), &shown)
	if read.Code != http.StatusOK || shown["staged"] != true || strings.TrimSpace(shown["incoming_root_pem"].(string)) != strings.TrimSpace(after.Incoming.RootPEM) {
		t.Fatalf("the staged root is not handed to the screen that waits for it: %d %v", read.Code, shown["incoming_root_pem"])
	}
	if strings.Contains(read.Body.String(), "PRIVATE KEY") {
		t.Fatal("a key in the answer")
	}

	// Devices cannot be asked to adopt two at once.
	ask(map[string]any{"make_next": true}, http.StatusConflict)
	again, _ := authority.Row(tenant)
	if again.Incoming == nil || again.Incoming.RootPEM != after.Incoming.RootPEM {
		t.Fatal("a second request replaced the staged authority")
	}
}
