package decision

import (
	"testing"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantrestriction"
)

// What a rule decides does not decide whether the restriction is planned: a rule that asks for a sign-in forwards
// the request once the person has signed in, and that request has to carry the header like any other.
func TestTheTenantRestrictionIsPlannedWithoutAnInspectionProfile(t *testing.T) {
	var google tenantrestriction.Provider
	for _, p := range tenantrestriction.Providers() {
		if p.ID == "google_workspace" {
			google = p
		}
	}
	planned := func(decision, status string, bypass bool) (bool, model.AccessDecision) {
		rule := tenantrestriction.Rule("customer", google, tenantrestriction.Setting{AllowedValue: "company.example", Enabled: true})
		rule.Status = status
		bundle := model.PolicyBundle{TenantID: "customer", SaaSCatalog: []model.SaaSCatalogEntry{tenantrestriction.Catalog("customer", google)}, SWGTenantRestrictionRules: []model.SWGTenantRestrictionRule{rule}}
		if bypass {
			bundle.SWGTLSBypassRules = []model.SWGTLSBypassRule{{ID: "leave-alone", TenantID: "customer", MatchType: "fqdn", Pattern: "accounts.google.com", Status: "active"}}
		}
		dec := Evaluator{PolicyBundle: bundle, Policies: []model.Policy{{ID: "rule", TenantID: "customer", Status: "active", Priority: 1, Conditions: map[string]any{"destination_port": "443"}, Action: model.PolicyAction{Decision: decision}}}}.Evaluate(
			model.DecisionRequest{TenantID: "customer", FQDN: "accounts.google.com", SNI: "accounts.google.com", Destination: "accounts.google.com", DestinationPort: 443, Protocol: "tcp", ServiceFamily: "https"})
		_, ok := decisionActionByType(dec.Actions, "inject_saas_tenant_restriction_header")
		return ok, dec
	}
	for _, decision := range []string{"allow", "require_authentication", "step_up"} {
		if ok, dec := planned(decision, "active", false); !ok {
			t.Errorf("%s: no header planned: %v", decision, dec.ReasonCodes)
		}
	}
	if ok, _ := planned("allow", "inactive", false); ok {
		t.Error("a restriction that is off was planned")
	}
	if ok, _ := planned("allow", "active", true); ok {
		t.Error("a connection that is left encrypted was given a header")
	}
}
