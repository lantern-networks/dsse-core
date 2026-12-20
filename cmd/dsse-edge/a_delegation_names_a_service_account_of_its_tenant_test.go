package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	nhi "github.com/lantern-networks/dsse-core/nhi"
)

// serviceAccountsForTest is a service-account registry holding the named accounts of each tenant, for a test that
// saves delegations naming them.
func serviceAccountsForTest(t *testing.T, accounts map[string][]string) *nhi.Store {
	t.Helper()
	store := nhi.NewStore()
	for tenant, ids := range accounts {
		for _, id := range ids {
			if _, err := store.Upsert(context.Background(), model.NonHumanIdentity{ID: id, Name: id, NHIType: "service_account", OwnerUserID: "owner", Status: "active"}, tenant, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	return store
}

// serviceAccountsThatCannotBeRead answers every read of the accounts with a failure.
type serviceAccountsThatCannotBeRead struct{ *nhi.Store }

func (serviceAccountsThatCannotBeRead) List(context.Context, string) ([]model.NonHumanIdentity, error) {
	return nil, errors.New("storage unavailable")
}

// A delegation was saved naming whatever service account was typed: one the tenant does not have, or another
// tenant's, and it acted for nobody. The account is looked up among the tenant's own service accounts, and any
// other id is refused the same way, with a code, and nothing is saved.
func TestADelegationNamesAServiceAccountOfItsOwnTenant(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	server := func(accounts nhi.RuntimeStore) http.Handler {
		writer, err := logs.NewWriter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { writer.Close() })
		return newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: connector.NewRegistry(), AdminAuth: newAdminAuthStore(), NonHumanIdentities: accounts})
	}
	delegation := func(id, account string) string {
		body, _ := json.Marshal(map[string]any{"id": id, "actor_nhi_id": account, "subject_user_id": "alice", "tool_ids": []string{"read_repo"}, "status": "active"})
		return string(body)
	}
	saved := func(handler http.Handler, id string) bool {
		rec := doAdmin(t, handler, http.MethodGet, "/admin/delegated-grants/"+id, "")
		return rec.Code == http.StatusOK
	}
	refusedAs := func(handler http.Handler, id, account string, status int, code string) {
		t.Helper()
		rec := doAdmin(t, handler, http.MethodPost, "/admin/delegated-grants", delegation(id, account))
		var refusal map[string]string
		if rec.Code != status || json.Unmarshal(rec.Body.Bytes(), &refusal) != nil || refusal["code"] != code || refusal["error"] == "" {
			t.Fatalf("delegation naming %q: %d %s, want %d %s", account, rec.Code, rec.Body.String(), status, code)
		}
		if code == "service_account_not_found" && (refusal["field"] != "actor_nhi_id" || refusal["value"] != account) {
			t.Fatalf("refusal does not name the account: %v", refusal)
		}
		if saved(handler, id) {
			t.Fatalf("a refused delegation naming %q was saved", account)
		}
	}

	handler := server(serviceAccountsForTest(t, map[string][]string{tenant: {"nhi_build_bot"}, "tenant_other": {"nhi_foreign_bot"}}))
	refusedAs(handler, "grant_mistyped", "nhi_build_bto", http.StatusBadRequest, "service_account_not_found")
	refusedAs(handler, "grant_foreign", "nhi_foreign_bot", http.StatusBadRequest, "service_account_not_found")
	if rec := doAdmin(t, handler, http.MethodPost, "/admin/delegated-grants", delegation("grant_own", "nhi_build_bot")); rec.Code != http.StatusOK {
		t.Fatalf("a delegation naming the tenant's own account was refused: %d %s", rec.Code, rec.Body.String())
	}
	if !saved(handler, "grant_own") {
		t.Fatal("the delegation naming the tenant's own account was not saved")
	}

	// A tenant with no service accounts has none a delegation can name.
	refusedAs(server(serviceAccountsForTest(t, map[string][]string{"tenant_other": {"nhi_build_bot"}})), "grant_none", "nhi_build_bot", http.StatusBadRequest, "service_account_not_found")
	// Accounts that cannot be read are not taken as present.
	refusedAs(server(serviceAccountsThatCannotBeRead{nhi.NewStore()}), "grant_outage", "nhi_build_bot", http.StatusServiceUnavailable, "service_accounts_unavailable")
}
