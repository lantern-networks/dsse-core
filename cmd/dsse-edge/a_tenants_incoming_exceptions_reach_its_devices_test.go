package main

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
)

// ★ A BLOCK EXCEPTION THE CONSOLE SHOWED AS ACTIVE WAS ON NO DEVICE (2026-12-15, the update lab). The
// organization's Internet Access rules lived in the rule store and its only policy-store settings were the
// incoming toggle and two exceptions. The control plane ships each tenant's settings to the Edges only for the
// tenants Store.Tenants names, and Tenants named none that had only those. Every Edge answered the Windows
// device "allow, no rules"; Steer said "0 rule(s) in place" for hours, and a connection from inside the
// blocked range went on being accepted. What is lost without this: the administrator's block of
// server-initiated connections, with nothing on any screen saying it is not in force.
//
// The whole way, as it runs: the control plane's bundle, an Edge applying it, and the export that Edge hands
// a device of that organization.
func TestATenantsIncomingExceptionsReachItsDevices(t *testing.T) {
	withTurns(t, 10*time.Second, 5*time.Second)
	was := edgeIsControlPlane
	edgeIsControlPlane = true
	t.Cleanup(func() { edgeIsControlPlane = was })
	const operator, token = "operator", "incoming-reach-token"
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: operator, TenantID: operator, Roles: []string{"admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: operator, TenantID: operator, TokenHash: adminTokenHash(token), Roles: []string{"admin"},
		Scopes: []string{"admin.policy.read"}, CreatedByAdminPrincipalID: operator,
		Status: "active", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	useTheFleetCredentialForTest(t, token+"-fleet", operator)

	cpStore := policy.NewStore(nil)
	cpStore.SetServerInitiatedEnabled("tenant_customer", true)
	cpStore.UpsertLegacyException("tenant_customer", model.LegacyException{ID: "lab-deny", TenantID: "tenant_customer",
		BusinessOwner: "lab", ExpiresAt: time.Now().Add(240 * time.Hour).UTC().Format(time.RFC3339), SourceServer: "100.72.0.0/16",
		Protocol: "tcp", Port: 18080, Mode: "deny", Status: "active"})
	signer := testAgentPolicySigner(t)
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Registry: connector.NewRegistry(), OperatorTenantID: operator,
		AdminAuth: auth, SiteStore: newDurableAdminSiteStore(t.TempDir() + "/sites.json"), FleetConfigStatus: newFleetConfigStatusStore(time.Second),
		EnrolledLedger: enrolledinventory.NewLedger(), AgentPolicySigner: signer, PolicyStore: cpStore})

	got := askAdmin(handler, token+"-fleet", http.MethodGet, "/admin/config-bundle", "")
	if got.Code != 200 {
		t.Fatalf("bundle: %d %s", got.Code, got.Body.String())
	}
	var envelope agentpolicy.Envelope
	if err := json.Unmarshal(got.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	edge := configBundleSource{tenantID: operator, verifyPubKeyHex: signer.PublicKeyHex(), requireSigned: true}
	signed, err := agentpolicy.VerifyAny(envelope, edge.acceptedVerifyKeys())
	if err != nil {
		t.Fatal(err)
	}
	var payload configBundlePayload
	if err := json.Unmarshal(signed, &payload); err != nil {
		t.Fatal(err)
	}
	named := false
	for _, section := range payload.TenantPolicies {
		if section.TenantID == "tenant_customer" {
			named = section.Config != nil && section.Config.ServerInitiatedEnabled && len(section.Config.LegacyExceptions) == 1
		}
	}
	if !named {
		t.Fatalf("the bundle does not carry the organization whose only settings are its incoming exceptions; no Edge will have them")
	}

	// The policy part of what the control plane sent, applied as an Edge applies it (the other sections need
	// stores this Edge is not given here).
	policyPart := configBundlePayload{Policies: payload.Policies, TenantConfig: payload.TenantConfig, TenantPolicies: payload.TenantPolicies}
	edgeStore := policy.NewStore(nil)
	if _, err := edge.apply(policyPart, configApplyTargets{policyStore: edgeStore}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	exp, err := incomingExportForTenant(edgeStore, "tenant_customer", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if exp.DefaultAction != "deny" || exp.RuleCount != 1 || exp.Rules[0].Action == "" || exp.Rules[0].SourceServer != "100.72.0.0/16" {
		t.Fatalf("the Edge hands the organization's devices %+v; want its block exception for 100.72.0.0/16", exp)
	}
}
