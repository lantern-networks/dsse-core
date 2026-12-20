package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/enrolltoken"
	"github.com/lantern-networks/dsse-core/logs"
)

// Twelfth to fourteenth reviews of 2026-11-20, P1: the routes an Edge uses to have its control plane take a one-time
// decision for the fleet answered any administrator who held admin.enrollment.write, then any API token of the
// operator's organization, then a person who was the operator, for an organization they were not delegated. Only
// the fleet's credential — the deployment's secret — and the deployment's break-glass credential are answered;
// any administrator is answered 403 and changes nothing, the operator included. And the admin door takes no
// report: one carrying what a report carries, even blank, is refused.
func TestAFleetRouteAnswersTheFleetOnly(t *testing.T) {
	old := operatorTenantConfigured()
	operatorTenantAuthority.Store("operator")
	t.Cleanup(func() { operatorTenantAuthority.Store(old) })

	ledger := enrolledinventory.NewLedger()
	unassigned, err := ledger.EnrollGroupForTenant("laptop", "", "", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	tokens := enrolltoken.NewStore()
	now := time.Now().UTC()
	tok, secret, err := tokens.Issue(enrolltoken.Policy{}, "org-a", "", "", "admin", "", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var as adminIdentity
	authenticated := func(_ string, h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { h(w, requestWithAdminIdentity(r, as)) }
	}
	mux := http.NewServeMux()
	registerEnrolledIdentityClaimFleetRoutes(mux, authenticated, adminRBACMatrixClaims{}, ledger, nil)
	registerEnrolmentTokenFleetRoutes(mux, authenticated, tokens, nil)
	registerDeviceAdmissionRoutes(mux, authenticated, serverConfig{EnrolledLedger: ledger, Evaluator: testEvaluator()},
		testEvaluator(), writer, nil, nil, nil, nil, nil, "", "", nil, nil)
	post := func(path, body string) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	fleet := map[string]string{
		"/admin/fleet/identity-claim/claim":    `{"tenant_id":"org-b","identity":"laptop","grant":0}`,
		"/admin/fleet/identity-claim/release":  `{"tenant_id":"org-b","identity":"laptop","grant":0}`,
		"/admin/fleet/identity-claim/backfill": `{"claims":[{"TenantID":"org-b","Identity":"laptop","Grant":0}]}`,
		"/admin/fleet/enrolment-token/verify":  `{"secret":"` + secret + `","tenant_id":"org-a"}`,
		"/admin/fleet/enrolment-token/spend":   `{"id":"` + tok.ID + `","tenant_id":"org-a","device_id":"laptop"}`,
	}
	for _, who := range []adminIdentity{
		{PrincipalID: "b-admin", TenantID: "org-b", Roles: []string{"admin"}, AuthMethod: "admin_session"},
		{PrincipalID: "b-token", TenantID: "org-b", Roles: []string{"admin"}, AuthMethod: "admin_api_token",
			Scopes: []string{"admin.enrollment.write"}},
		// An administrator of the operator's organization, with a token of their own (thirteenth review).
		{PrincipalID: "op-admin", TenantID: "operator", Roles: []string{"admin"}, AuthMethod: "admin_api_token",
			Scopes: []string{"admin.enrollment.write"}},
		// The operator, as a person and with a token of their own (fourteenth review).
		{PrincipalID: "operator", TenantID: "operator", Roles: []string{"admin", "super_admin"}, AuthMethod: "admin_session"},
		{PrincipalID: "operator", TenantID: "operator", Roles: []string{"admin", "super_admin"}, AuthMethod: "admin_api_token",
			Scopes: []string{"*"}},
		// The fleet's credential, without the permission the route asks for.
		{PrincipalID: "fleet", TenantID: "operator", Roles: []string{"admin"}, AuthMethod: adminFleetAuthMethod,
			Scopes: []string{"admin.policy.read"}},
	} {
		as = who
		for path, body := range fleet {
			if code, _ := post(path, body); code != http.StatusForbidden {
				t.Errorf("%s of organization %s at %s was answered %d", who.AuthMethod, who.TenantID, path, code)
			}
		}
	}
	// The admin door registers devices; it takes no report, however blank what a report carries is.
	as = adminIdentity{PrincipalID: "b-admin", TenantID: "org-b", Roles: []string{"admin"}, AuthMethod: "admin_session"}
	for _, field := range []string{`"machine_ref":"m-1"`, `"registration":"` + unassigned.Registration + `"`, `"grant":0`,
		`"machine_ref":""`, `"registration":" "`, `"grant":null`} {
		if code, _ := post("/admin/enrolled-devices", `{"identity":"laptop",`+field+`}`); code != http.StatusBadRequest {
			t.Errorf("a registration carrying %s was answered %d", field, code)
		}
	}
	if e, _ := ledger.EntryFor("laptop"); e.TenantID != "" || e.ClaimedAt != "" || e.DeviceEnrolledAt != "" || e.MachineRef != "" {
		t.Fatalf("an administrator who is not the fleet changed a device the operator gave nobody: %+v", e)
	}
	if got, _ := tokens.Verify(secret, "org-a", now); got.UsedAt != "" {
		t.Fatal("an administrator who is not the fleet spent an organization's enrolment token")
	}
	// No route makes a report but the machine door.
	if code, _ := post("/admin/fleet/enrolment-report", `{"identity":"laptop","tenant_id":"org-b"}`); code != http.StatusNotFound {
		t.Fatalf("a report route other than the machine door answered %d", code)
	}

	// The fleet's credential is answered.
	as = adminIdentity{PrincipalID: "fleet", TenantID: "operator", Roles: []string{"admin"}, AuthMethod: adminFleetAuthMethod,
		Scopes: fleetCredentialScopes}
	if code, body := post("/admin/fleet/enrolment-token/verify", fleet["/admin/fleet/enrolment-token/verify"]); code != http.StatusOK ||
		strings.Contains(body, `"error"`) {
		t.Fatalf("the fleet's credential was answered %d %s", code, body)
	}
	// A claim names its device.
	if code, _ := post("/admin/fleet/identity-claim/claim", `{"tenant_id":"org-b","identity":" ","grant":0}`); code != http.StatusBadRequest {
		t.Fatalf("a claim of no device was answered %d", code)
	}
	// A control plane whose ledger is on its own machine takes no claim for the fleet, and says why.
	if code, body := post("/admin/fleet/identity-claim/claim", `{"tenant_id":"org-b","identity":"phone","grant":0}`); code != http.StatusOK ||
		!strings.Contains(body, "on its own machine") {
		t.Fatalf("a claim on a ledger kept on one machine was answered %d %s", code, body)
	}
	if _, ok := ledger.EntryFor("phone"); ok {
		t.Fatal("a claim on a ledger kept on one machine registered the name")
	}
}

// Fourteenth review, P1: the fleet's credential is not a credential an administrator issues. It is the deployment's
// secret: a request presenting it is the fleet, with the fleet's permissions; nothing on the admin surface makes it,
// no role names it to give to a person, and a token or a session is never the fleet, whatever it carries.
func TestTheFleetsCredentialIsTheDeploymentsSecret(t *testing.T) {
	old := operatorTenantConfigured()
	operatorTenantAuthority.Store("operator")
	t.Cleanup(func() { operatorTenantAuthority.Store(old) })
	previous := theFleetsCredential.Load()
	t.Cleanup(func() { theFleetsCredential.Store(previous) })
	configureFleetCredential("the-deployments-secret")

	ask := func(bearer string) (adminIdentity, bool) {
		r := httptest.NewRequest(http.MethodGet, "/admin/config-bundle", nil)
		r.Header.Set("Authorization", "Bearer "+bearer)
		identity, ok, err := adminRequestIdentity(r, "operator", "", newAdminAuthStore(), false, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return identity, ok
	}
	identity, ok := ask("the-deployments-secret")
	if !ok || !adminIdentityIsTheFleet(identity) || identity.TenantID != "operator" ||
		!adminScopeAllowed(identity, "admin.enrollment.write") || adminScopeAllowed(identity, "admin.policy.write") {
		t.Fatalf("the deployment's secret is answered as %+v", identity)
	}
	if identity, ok := ask("the-deployments-secret-"); ok && adminIdentityIsTheFleet(identity) {
		t.Fatal("another bearer was answered as the fleet")
	}
	// No role is the fleet's, so none can be given to a person or put on a token.
	if adminRoleKnown("fleet") || len(adminUnknownTokenRoles([]string{"fleet"})) != 1 {
		t.Fatal("a role names the fleet")
	}
	for _, person := range []adminIdentity{
		{TenantID: "operator", Roles: []string{"owner"}, AuthMethod: "admin_api_token", Scopes: []string{"*"}},
		{TenantID: "operator", Roles: []string{"admin", "super_admin"}, AuthMethod: "admin_session"},
	} {
		if adminIdentityIsTheFleet(person) {
			t.Fatalf("%+v is the fleet", person)
		}
	}
	// Without the secret configured, nothing is the fleet.
	configureFleetCredential("")
	if identity, ok := ask("the-deployments-secret"); ok && adminIdentityIsTheFleet(identity) {
		t.Fatal("the fleet was answered with no secret configured")
	}
}

// Twelfth and thirteenth reviews, P1: a report queued by an earlier release says nothing of what it was made under.
// Taken for an administrator's registration it enabled a device an administrator had disabled while it waited. At
// the machine door it is a report whatever its body carries: refused for a disabled device. And a report names the
// organization the device enrolled into.
func TestAReportThatSaysNothingIsStillAReport(t *testing.T) {
	ledger := enrolledinventory.NewLedger()
	if _, err := ledger.EnrollGroupForTenant("laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.SetEnabledChecked("laptop", false, "t"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerEnrolmentReportRoute(mux, ledger, nil, "", true, nil)
	report := func(body string) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/enrolment-report", strings.NewReader(body)))
		return rec.Code
	}
	if code := report(`{"identity":"laptop","tenant_id":"org","note":"queued by an earlier release"}`); code != http.StatusConflict {
		t.Fatalf("a report that says nothing of what it was made under was answered %d", code)
	}
	if e, _ := ledger.EntryFor("laptop"); e.Enabled || e.DeviceEnrolledAt != "" {
		t.Fatalf("a report enabled, or recorded, a device an administrator disabled: %+v", e)
	}
	if code := report(`{"identity":"phone"}`); code != http.StatusBadRequest {
		t.Fatalf("a report that names no organization was answered %d", code)
	}
	if _, ok := ledger.EntryFor("phone"); ok {
		t.Fatal("a report that names no organization registered the device")
	}
}
