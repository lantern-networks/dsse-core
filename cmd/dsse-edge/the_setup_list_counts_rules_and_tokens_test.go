package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolltoken"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policyrule"
)

type compiledPolicies int

func (n compiledPolicies) Snapshot(string) []model.Policy { return make([]model.Policy, n) }

// 0.5.3: one more rule took "5 rules" to "41 rules" (what the rules compile to), and a token waiting to be used
// read "Not set", asked of an Edge, which holds none to list.
func TestTheSetupListCountsRulesAndUsableTokens(t *testing.T) {
	now := time.Now().UTC()
	rules := policyrule.NewStore()
	for i, status := range []string{policyrule.StatusActive, policyrule.StatusActive, "disabled"} {
		plane := policyrule.PlaneEgress
		if i == 1 {
			plane = policyrule.PlaneEastWest
		}
		if _, err := rules.Upsert(policyrule.Rule{ID: fmt.Sprint("r", i), TenantID: "t", Plane: plane, Status: status, Name: "r",
			Source: []string{"*"}, Destination: []string{"*"}, Action: policyrule.Action{Access: policyrule.AccessAllow}}); err != nil {
			t.Fatal(err)
		}
	}
	tokens := enrolltoken.NewStore()
	report := func(edge bool, store *policyrule.Store, held enrolltoken.Authority) map[string]organizationSetupItem {
		out := map[string]organizationSetupItem{}
		for _, item := range organizationSetupReport(organizationSetupSources{Tenant: adminTenantModel{TenantID: "t"}, TenantExists: true,
			Config: serverConfig{RuleStore: store, EnrolmentTokens: held}, Policies: compiledPolicies(41), EnforcementEdge: edge, Now: now}) {
			out[item.Key] = item
		}
		return out
	}
	edge := report(true, rules, tokens)
	if got := edge["policy"]; got.State != organizationSetupDone || got.Values["count"] != 2 {
		t.Fatalf("rules: %s %v", got.State, got.Values)
	}
	if got := report(true, policyrule.NewStore(), tokens)["policy"]; got.State != organizationSetupDone {
		t.Fatalf("an organization enforced by policies made elsewhere reads %s", got.State)
	}
	if got := edge["enrolment"]; got.State != organizationSetupNotHere {
		t.Fatalf("an Edge answered %s about the tokens the control plane keeps", got.State)
	}
	if got := report(false, rules, tokens)["enrolment"]; got.State != organizationSetupMissing {
		t.Fatalf("without a token: %s", got.State)
	}
	for _, expires := range []time.Time{now.Add(time.Hour), now.Add(2 * time.Hour)} {
		if _, _, err := tokens.Issue(enrolltoken.Policy{}, "t", "", "", "admin", "", expires, now); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(90 * time.Minute) // the first has expired
	if got := report(false, rules, tokens)["enrolment"]; got.State != organizationSetupDone || got.Values["count"] != 1 {
		t.Fatalf("with one usable token: %s %v", got.State, got.Values)
	}
}
