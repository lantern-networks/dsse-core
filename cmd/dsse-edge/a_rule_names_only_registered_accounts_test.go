package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// A rule that restricts a service is saved only when the organization has registered its accounts there. A disabled
// rule can wait for them.
func TestARuleThatRestrictsNeedsRegisteredAccounts(t *testing.T) {
	assets := assetcatalog.NewStore()
	assets.SetBuiltInCatalog(builtInCatalogAssets())
	rules := policyrule.NewStore()
	mux := http.NewServeMux()
	registerRulesAdmin(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, rules, assets, nil, nil, "", nil,
		func(tenant, provider string) bool { return tenant == "customer" && provider == "openai_chatgpt" })
	save := func(tenant, group, extra string) int {
		r := httptest.NewRequest(http.MethodPost, "/admin/rules", strings.NewReader(`{"plane":"egress","priority":10,"source":["*"],"destination":["`+group+`"],"action":{"access":"allow","saas_tenant_restriction":true}`+extra+`}`))
		r = requestWithAdminIdentity(r, adminIdentity{PrincipalID: "a", TenantID: tenant, Roles: []string{"admin"}, AuthMethod: "admin_session"})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	for _, tc := range []struct {
		tenant, group, extra string
		want                 int
	}{
		{"customer", "bi-grp-openai", "", 200},
		{"customer", "bi-grp-anthropic", "", 422},
		{"customer", "bi-grp-anthropic", `,"status":"disabled"`, 200},
		{"other", "bi-grp-openai", "", 422},
		{"customer", "bi-grp-slack", "", 400},
	} {
		if got := save(tc.tenant, tc.group, tc.extra); got != tc.want {
			t.Errorf("%+v: %d", tc, got)
		}
	}
	if n := len(rules.List("customer", "")); n != 2 {
		t.Errorf("%d rules saved", n)
	}
}
