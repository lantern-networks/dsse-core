package main

import (
	"testing"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
)

// A route's evaluator is built for the organization this Edge was started for. A caller of another organization,
// bound to its own by its certificate, was then decided — or answered — under this Edge's organization's
// settings: its east-west posture, rules and grants on the decision route, its bypass rules and inspections on
// the readiness route. The evaluator is the bound organization's.
func TestTheEvaluatorIsTheOneOfTheOrganizationTheRequestWasBoundTo(t *testing.T) {
	const edgeTenant, callerTenant = "tenant-a-this-edge", "tenant-b-the-caller"
	store := policy.NewStore(nil)
	on, off := true, false
	if err := store.ApplyEastWestUpdateConfirmed(edgeTenant, nil, nil, &on, &on); err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyEastWestUpdateConfirmed(callerTenant, nil, nil, &off, &off); err != nil {
		t.Fatal(err)
	}
	base := decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: edgeTenant}}
	forThisEdge := runtimeEvaluatorForPolicyStore(base, store)
	if !forThisEdge.EastWestEnabled || !forThisEdge.EastWestAllowUnmatched {
		t.Fatal("fixture: this Edge's organization's settings were not applied, so the test proves nothing")
	}

	forCaller := evaluatorForTheOrganization(base, store, forThisEdge, callerTenant)
	if forCaller.PolicyBundle.TenantID != callerTenant {
		t.Fatalf("the evaluator is for %q, not for the organization the request was bound to", forCaller.PolicyBundle.TenantID)
	}
	if forCaller.EastWestEnabled || forCaller.EastWestAllowUnmatched {
		t.Fatal("the caller's request would be decided under this Edge's organization's east-west settings")
	}
	// The same organization, or none named, keeps the evaluator it has.
	for _, tenant := range []string{edgeTenant, " " + edgeTenant + " ", ""} {
		same := evaluatorForTheOrganization(base, store, forThisEdge, tenant)
		if same.PolicyBundle.TenantID != edgeTenant || !same.EastWestEnabled {
			t.Fatalf("tenant %q: the evaluator of this Edge's organization was replaced", tenant)
		}
	}
}
