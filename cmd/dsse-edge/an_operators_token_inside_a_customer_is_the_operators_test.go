package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// An operator who works inside a customer's organization while it is delegated can mint an API token there. The
// token belongs to the customer's organization and its creator stays a principal of the operator's. Every check
// that asks "is this the organization itself, or the operator reaching in" compared the token's organization, so
// the token was the customer: it went on working after the customer withdrew the delegation, it turned the
// delegation back on as the customer's own act, it approved the operator's own elevation, and what it did was
// recorded without the operator's name. The creator's organization answers that question. Such a token does what
// the operator may do there now: nothing while the organization has not delegated, and nothing that is the
// organization's own to say.
func TestAnOperatorsTokenInsideACustomerIsTheOperators(t *testing.T) {
	const operator, customer = "tenant_lab_001", "tenant_northwind"
	now := time.Now().UTC()
	logDir := t.TempDir()
	writer, err := logs.NewWriter(logDir)
	if err != nil {
		t.Fatal(err)
	}
	auth := newAdminAuthStore()
	principal := func(id, tenant string, roles ...string) {
		auth.UpsertPrincipal(adminPrincipal{ID: id, TenantID: tenant, Subject: "sub_" + id, Email: id + "@example.invalid",
			Roles: roles, IDPID: "keycloak_lab", Status: "active", CreatedAt: now.Add(-time.Hour).Format(time.RFC3339)})
	}
	token := func(raw, tenant, by string, roles ...string) {
		auth.UpsertAPIToken(adminAPIToken{ID: "tok_" + raw, TenantID: tenant, Name: raw, TokenHash: adminTokenHash(raw),
			Roles: roles, Scopes: []string{"*"}, CreatedByAdminPrincipalID: by,
			CreatedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Status: "active"})
	}
	principal("adm_operator", operator, "admin", "super_admin")
	principal("adm_northwind", customer, "admin")
	token("the-operators-own", operator, "adm_operator", "admin", "super_admin")
	token("the-customers-own", customer, "adm_northwind", "admin")
	token("left-behind", customer, "adm_operator", "admin") // minted by the operator inside the customer's organization
	tenants := newAdminTenantModelStore(model.PolicyBundle{}, now)
	if _, err := tenants.Put(context.Background(), adminTenantModel{TenantID: customer, DisplayName: customer, Status: "active"}, now); err != nil {
		t.Fatal(err)
	}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: connector.NewRegistry(),
		AdminAuth: auth, TenantModelStore: tenants, OperatorTenantID: operator, EnrolledLedger: enrolledinventory.NewLedger()})
	call := func(bearer, method, path, operate string, body any) (int, string) {
		t.Helper()
		return operatorEnvelopeCall(t, handler, bearer, method, path, operate, body)
	}
	delegated := func() bool {
		t.Helper()
		tenant, err := tenants.Get(context.Background(), customer)
		if err != nil {
			t.Fatal(err)
		}
		return tenant.OperatorManaged
	}

	// While the organization is delegated, the token does the organization's ordinary work.
	delegate(t, tenants, customer, true, false)
	if code, body := call("left-behind", http.MethodGet, "/admin/rules", "", nil); code != http.StatusOK {
		t.Fatalf("the operator's token could not work inside a delegated organization: HTTP %d %s", code, body)
	}

	// The customer withdraws the delegation.
	if code, body := call("the-customers-own", http.MethodPut, "/admin/operator-delegation", "", map[string]any{"managed": false}); code != http.StatusOK || delegated() {
		t.Fatalf("the customer could not withdraw its delegation: HTTP %d %s", code, body)
	}
	if code, body := call("left-behind", http.MethodGet, "/admin/rules", "", nil); code != http.StatusForbidden {
		t.Errorf("the operator's token read the organization's rules after the delegation was withdrawn: HTTP %d %s", code, body)
	}
	if code, body := call("left-behind", http.MethodPut, "/admin/operator-delegation", "", map[string]any{"managed": true}); code != http.StatusForbidden || delegated() {
		t.Errorf("the operator's token turned the delegation back on (delegated=%v): HTTP %d %s", delegated(), code, body)
	}
	// The customer's own token still does both.
	if code, body := call("the-customers-own", http.MethodGet, "/admin/rules", "", nil); code != http.StatusOK {
		t.Errorf("the customer's own token: HTTP %d %s", code, body)
	}

	// The customer delegates again and asks to approve every elevation. The operator's token does not approve
	// the operator's elevation, and cannot take that requirement away.
	if code, body := call("the-customers-own", http.MethodPut, "/admin/operator-delegation", "", map[string]any{"managed": true, "elevation_requires_approval": true}); code != http.StatusOK || !delegated() {
		t.Fatalf("the customer could not delegate again: HTTP %d %s", code, body)
	}
	code, body := call("the-operators-own", http.MethodPost, "/admin/operator-elevations", customer, map[string]any{"minutes": 10})
	if code != http.StatusCreated {
		t.Fatalf("the operator could not ask for an elevation: HTTP %d %s", code, body)
	}
	var asked struct {
		Elevation struct {
			ID string `json:"id"`
		} `json:"elevation"`
	}
	if err := json.Unmarshal([]byte(body), &asked); err != nil || asked.Elevation.ID == "" {
		t.Fatalf("no elevation was named: %s", body)
	}
	if code, body := call("left-behind", http.MethodPost, "/admin/operator-elevations/"+asked.Elevation.ID+"/approve", "", nil); code != http.StatusForbidden {
		t.Errorf("the operator's token approved the operator's own elevation: HTTP %d %s", code, body)
	}
	if code, body := call("left-behind", http.MethodPut, "/admin/operator-delegation", "", map[string]any{"elevation_requires_approval": false}); code != http.StatusForbidden {
		t.Errorf("the operator's token removed the customer's approval requirement: HTTP %d %s", code, body)
	}
	if code, body := call("the-customers-own", http.MethodPost, "/admin/operator-elevations/"+asked.Elevation.ID+"/approve", "", nil); code != http.StatusOK {
		t.Errorf("the customer could not approve the elevation: HTTP %d %s", code, body)
	}

	// What the token changes while delegated is recorded as the operator's act in the customer's trail.
	if code, body := call("left-behind", http.MethodPost, "/admin/device-groups", "", map[string]any{"name": "made-with-the-operators-token"}); code >= 300 {
		t.Fatalf("the operator's token could not do ordinary work inside the delegated organization: HTTP %d %s", code, body)
	}
	raw, err := os.ReadFile(filepath.Join(logDir, "audit.log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	stamped := false
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var row struct {
			TenantID string         `json:"tenant_id"`
			Metadata map[string]any `json:"metadata"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || !strings.Contains(line, "/admin/device-groups") {
			continue
		}
		if row.Metadata["operator_principal_id"] == "adm_operator" && row.Metadata["operator_tenant_id"] == operator {
			stamped = true
		}
	}
	if !stamped {
		t.Errorf("what the operator's token changed is not recorded as the operator's act")
	}
}
