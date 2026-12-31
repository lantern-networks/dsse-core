package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/revocation"
)

// GET /admin/revocations is the feed an Edge pulls to enforce every organization's blocks, and it names every
// organization's blocked devices. It was answered to any caller of the node's own organization who may read
// devices: a read-only auditor of the operator's organization, who holds no role that crosses organizations, and —
// where a deployment's Edges are a customer's — that customer's auditor. It is answered to the fleet's credential,
// which is what an Edge presents, and to an operator who is answered for the whole deployment.
func TestTheRevocationFeedIsTheFleets(t *testing.T) {
	const operator = "tenant_lab_001" // testEvaluator's organization: this node's, and the operator's
	now := time.Now().UTC()
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	auth := newAdminAuthStore()
	for raw, roles := range map[string][]string{"the-operators-auditor": {"auditor"}, "the-operator": {"admin", "super_admin"}} {
		auth.UpsertPrincipal(adminPrincipal{ID: "adm_" + raw, TenantID: operator, Subject: "sub_" + raw, Email: raw + "@example.invalid",
			Roles: roles, IDPID: "keycloak_lab", Status: "active", CreatedAt: now.Add(-time.Hour).Format(time.RFC3339)})
		auth.UpsertAPIToken(adminAPIToken{ID: "tok_" + raw, TenantID: operator, Name: raw, TokenHash: adminTokenHash(raw),
			Roles: roles, Scopes: []string{"*"}, CreatedByAdminPrincipalID: "adm_" + raw,
			CreatedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Status: "active"})
	}
	overlay := revocation.NewAdmissionRevocations()
	overlay.Revoke("another-organizations-pc", "blocked there")
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdmissionRevocations: overlay, Writer: writer,
		Registry: connector.NewRegistry(), AdminAuth: auth, OperatorTenantID: operator})
	t.Cleanup(func() { configureFleetCredential("") })
	configureFleetCredential("the-fleets-secret")
	feed := func(bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/admin/revocations", nil)
		req.Header.Set("authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := feed("the-operators-auditor"); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "another-organizations-pc") {
		t.Errorf("a read-only auditor of the operator's organization read the feed: HTTP %d %s", rec.Code, rec.Body)
	}
	for _, who := range []string{"the-fleets-secret", "the-operator"} {
		if rec := feed(who); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "another-organizations-pc") {
			t.Errorf("%s is not answered the feed: HTTP %d %s", who, rec.Code, rec.Body)
		}
	}
}
