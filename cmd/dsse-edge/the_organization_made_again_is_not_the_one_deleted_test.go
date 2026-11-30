package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/grantstore"
	"github.com/lantern-networks/dsse-core/model"
)

// The first acceptance condition of the lifecycle design of 2026-11-20 (docs/design_inventory_and_authority_lifecycle_
// 20261120.ja.md), through the administrators' API and the grant report route: organization A is deleted and erased;
// B is made with the same name, and a device of B's is granted access; then an Edge that was cut off sends again A's
// deletion and A's grant. B stands and its grant holds; A's grant does not come back. And again where the
// organization made again has A's very id — a path that does not mint one (a seed made again at start): the
// incarnation is what tells the two apart.
func TestTheOrganizationMadeAgainIsNotTheOneDeleted(t *testing.T) {
	const operator, token = "tenant_operator_001", "an-operators-token"
	now := time.Now().UTC()
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "op", TenantID: operator, Roles: []string{"super_admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: "op-token", TokenHash: adminTokenHash(token), CreatedByAdminPrincipalID: "op", TenantID: operator,
		Roles: []string{"super_admin"}, Scopes: []string{"*"}, Status: "active", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)})
	tenants, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "tenants.json"), operator)
	if err != nil {
		t.Fatal(err)
	}
	cp := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: auth, TenantModelStore: tenants, OperatorTenantID: operator})
	call := func(method, path string, body any) (int, []byte) {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		cp.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}
	create := func(name string) adminTenantModel {
		t.Helper()
		code, raw := call(http.MethodPost, "/admin/tenants", map[string]any{"display_name": name})
		var made adminTenantModel
		if err := json.Unmarshal(raw, &made); err != nil || code != http.StatusOK || made.TenantID == "" || made.Incarnation == "" {
			t.Fatalf("make %q: %d %s", name, code, raw)
		}
		return made
	}
	deletion := func(m adminTenantModel) string {
		return "/admin/tenants/" + url.PathEscape(m.TenantID) + "?incarnation=" + url.QueryEscape(m.Incarnation)
	}
	grants := grantstore.NewStore()
	reports := http.NewServeMux()
	registerGrantReportRoute(reports, grants, nil, "", true, tenants)
	report := func(g grantstore.Grant) int {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"grants": []grantstore.Grant{g}})
		rec := httptest.NewRecorder()
		reports.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/grant-report", bytes.NewReader(raw)))
		return rec.Code
	}
	grantOf := func(id string, m adminTenantModel) grantstore.Grant {
		g := accessIngestGrant(id, now)
		g.TenantID, g.TenantIncarnation = m.TenantID, m.Incarnation
		return g
	}

	// A, and a grant of A's minted on an Edge that is then cut off; A's deletion and erasure.
	a := create("Sales")
	stale := grantOf("a-device", a)
	if code, _ := call(http.MethodDelete, "/admin/tenants/"+url.PathEscape(a.TenantID), nil); code != http.StatusPreconditionRequired {
		t.Fatalf("a deletion that names no incarnation was taken: %d", code)
	}
	// A deletion of an organization this registry holds no record of is recorded in the incarnation it names.
	if code, raw := call(http.MethodDelete, "/admin/tenants/never-held?incarnation=one-elsewhere", nil); code != http.StatusOK {
		t.Fatalf("a deletion of an organization never held here: %d %s", code, raw)
	}
	recorded := ""
	for _, d := range tenants.DeletedTenants() {
		if d.TenantID == "never-held" {
			recorded = d.Incarnation
		}
	}
	if recorded != "one-elsewhere" {
		t.Fatalf("the deletion of an organization never held here does not name its incarnation: %q", recorded)
	}
	if code, raw := call(http.MethodDelete, deletion(a), nil); code != http.StatusOK {
		t.Fatalf("delete A: %d %s", code, raw)
	}
	// The erasure is of the lifetime deleted: one naming another lifetime is refused, and orders nothing (final review of
	// 2026-11-20).
	if code, raw := call(http.MethodPost, "/admin/tenants/"+a.TenantID+"/purge", map[string]string{"confirm_tenant_id": a.TenantID,
		"incarnation": "another-lifetime"}); code != http.StatusPreconditionFailed || len(tenants.PurgeOrders()) != 0 {
		t.Fatalf("an erasure naming another lifetime than the one deleted was taken: %d %s", code, raw)
	}
	if code, raw := call(http.MethodPost, "/admin/tenants/"+a.TenantID+"/purge", map[string]string{"confirm_tenant_id": a.TenantID,
		"incarnation": a.Incarnation}); code != http.StatusOK {
		t.Fatalf("erase A: %d %s", code, raw)
	}
	if orders := tenants.PurgeOrders(); len(orders) != 1 || orders[0].TenantID != a.TenantID || orders[0].Incarnation != a.Incarnation {
		t.Fatalf("the erasure ordered is not of A's lifetime: %+v", orders)
	}
	// B, made with the same name, and its device's grant.
	b := create("Sales")
	if b.Incarnation == a.Incarnation {
		t.Fatal("the organization made again has the deleted one's incarnation")
	}
	if code := report(grantOf("b-device", b)); code != http.StatusOK {
		t.Fatalf("B's grant was refused: %d", code)
	}
	// The cut-off Edge sends A's deletion and A's grant again.
	if code, raw := call(http.MethodDelete, deletion(a), nil); code != http.StatusOK && code != http.StatusPreconditionFailed {
		t.Fatalf("A's deletion sent again: %d %s", code, raw)
	}
	if code := report(stale); code == http.StatusOK {
		t.Fatal("A's grant came back after A was erased")
	}
	if lifetime, _ := tenants.OrganizationLifetime(context.Background(), b.TenantID); lifetime.Incarnation != b.Incarnation {
		t.Fatalf("B did not stand: %+v", lifetime)
	}
	if _, ok := grants.Get("b-device"); !ok {
		t.Fatal("B's grant did not hold")
	}
	if _, ok := grants.Get("a-device"); ok {
		t.Fatal("A's grant was recorded")
	}

	// Again where the organization made again has A's very id.
	same, err := tenants.Put(context.Background(), adminTenantModel{TenantID: a.TenantID, DisplayName: "Sales", Status: "active"}, now)
	if err != nil || same.Incarnation == "" || same.Incarnation == a.Incarnation {
		t.Fatalf("the organization made again under A's id: %+v %v", same, err)
	}
	if code, _ := call(http.MethodDelete, deletion(a), nil); code != http.StatusPreconditionFailed {
		t.Fatalf("A's deletion, sent again, was not refused for the organization made again under its id: %d", code)
	}
	if lifetime, _ := tenants.OrganizationLifetime(context.Background(), a.TenantID); lifetime.Incarnation != same.Incarnation {
		t.Fatalf("A's deletion deleted the organization made again under its id: %+v", lifetime)
	}
	if code := report(stale); code != http.StatusConflict {
		t.Fatalf("A's grant was taken as the organization made again under its id: %d", code)
	}
	if code := report(grantOf("same-device", same)); code != http.StatusOK {
		t.Fatalf("a grant of the organization made again under A's id was refused: %d", code)
	}

	// And an Edge applying the control plane's record of A's deletion keeps the organization made again under its id.
	edge, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "edge.json"), operator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := edge.Put(withTheIncarnationsCarried(context.Background()), same, now); err != nil {
		t.Fatal(err)
	}
	held, _ := edge.List(context.Background())
	if _, err := applyCarriedTenantDeletions(context.Background(), edge, &tenantModelBundle{
		Deleted: []tenantDeletion{{TenantID: a.TenantID, Incarnation: a.Incarnation}}}, held); err != nil {
		t.Fatal(err)
	}
	if lifetime, _ := edge.OrganizationLifetime(context.Background(), a.TenantID); lifetime.Incarnation != same.Incarnation {
		t.Fatalf("an Edge deleted the organization made again under A's id on A's deletion: %+v", lifetime)
	}
	// Its own deletion is applied.
	if _, err := applyCarriedTenantDeletions(context.Background(), edge, &tenantModelBundle{
		Deleted: []tenantDeletion{{TenantID: a.TenantID, Incarnation: same.Incarnation}}}, held); err != nil {
		t.Fatal(err)
	}
	if lifetime, _ := edge.OrganizationLifetime(context.Background(), a.TenantID); !lifetime.Deleted {
		t.Fatalf("an Edge kept an organization whose own deletion it was sent: %+v", lifetime)
	}
}

// The control plane's mint, as the authentication authority: a grant is minted in the organization's live lifetime —
// given it where the Edge named none — and refused where the Edge names another, or the organization is deleted.
func TestTheAuthorityMintsInTheLiveLifetimeOnly(t *testing.T) {
	now := time.Now().UTC()
	tenants, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "tenants.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	live, err := tenants.Put(context.Background(), adminTenantModel{TenantID: "org", Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAuthenticationGrantAuthority(mux, grantstore.NewStore(), "", func(*http.Request, string) bool { return true }, tenants)
	mint := func(id, tenant, incarnation string) (int, grantstore.Grant) {
		t.Helper()
		g := grantstore.Grant{GrantID: id, TenantID: tenant, TenantIncarnation: incarnation, UserID: "person", IdPID: "idp",
			Issuer: "https://idp.example", ProviderConfigSHA256: strings.Repeat("a", 64), Scope: "app",
			RequiredFeatures: []string{grantstore.FeatureScopedAuthorization}}
		raw, _ := json.Marshal(authenticationGrantRequest{Grant: g, TTLSeconds: 600, ExpiresNotAfter: time.Now().Add(time.Hour)})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/authentication-grants/mint", bytes.NewReader(raw)))
		var answer authenticationGrantResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &answer)
		if answer.Grant != nil {
			return rec.Code, *answer.Grant
		}
		return rec.Code, grantstore.Grant{}
	}
	if code, g := mint("named-none", "org", ""); code != http.StatusOK || g.TenantIncarnation != live.Incarnation {
		t.Fatalf("a grant naming no lifetime was not minted in the live one: %d %q", code, g.TenantIncarnation)
	}
	if code, _ := mint("named-live", "org", live.Incarnation); code != http.StatusOK {
		t.Fatalf("a grant of the live lifetime was refused: %d", code)
	}
	if code, _ := mint("named-another", "org", "an-earlier-lifetime"); code != http.StatusConflict {
		t.Fatalf("a grant of another lifetime was minted: %d", code)
	}
	if err := tenants.Delete(context.Background(), "org"); err != nil {
		t.Fatal(err)
	}
	if code, _ := mint("after-deletion", "org", live.Incarnation); code != http.StatusGone {
		t.Fatalf("a grant was minted in a deleted organization: %d", code)
	}
}

// An Edge mints a grant in the lifetime of its organization that its registry holds — its copy of the control plane's —
// and none in an organization whose deletion it holds; and the grant it minted itself is the one it reports.
func TestAnEdgeMintsInTheLifetimeItHolds(t *testing.T) {
	now := time.Now().UTC()
	registry, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "edge.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	held, err := registry.Put(withTheIncarnationsCarried(context.Background()), adminTenantModel{TenantID: "org", Status: "active", Incarnation: "the-authoritys"}, now)
	if err != nil {
		t.Fatal(err)
	}
	broker := &clientlessBroker{organizations: registry, grants: grantstore.NewStore()}
	candidate := grantstore.Grant{GrantID: "edge-minted", TenantID: "org", UserID: "person", IdPID: "idp", Scope: "app"}
	minted, err := broker.mintGrant(context.Background(), candidate, time.Hour, now)
	if err != nil || minted.TenantIncarnation != held.Incarnation {
		t.Fatalf("the grant was not minted in the lifetime this Edge holds: %q %v", minted.TenantIncarnation, err)
	}
	if !mintedHereAndNotYetHeld("edge-minted") {
		t.Fatal("a grant this Edge minted is not one it reports")
	}
	if err := registry.Delete(context.Background(), "org"); err != nil {
		t.Fatal(err)
	}
	candidate.GrantID = "after-deletion"
	if _, err := broker.mintGrant(context.Background(), candidate, time.Hour, now); err == nil {
		t.Fatal("a grant was minted in an organization whose deletion this Edge holds")
	}
}
