package policyrule

import (
	"reflect"
	"testing"
)

// A Connector Access rule written for people must reach the enforcement primitive as people. Before
// 2026-12-10 every source was handed to the device resolver, a person resolved to no device, and the rule
// compiled to the match-nothing sentinel: "deny Contractors" applied to nobody.
func TestConnectorAccessRuleNamingPeopleCompilesToPeople(t *testing.T) {
	r := fakeEWResolver{src: map[string][]string{"grp-clients": {"dev-alice", "dev-bob"}}, dest: map[string][]string{"grp-servers": {"db.internal"}}, proto: map[string]map[string][]int{"svc-smb": {"tcp": {445}}}}
	rule := func(access string, source ...string) []Rule {
		return []Rule{{ID: "r", TenantID: "t", Plane: PlaneEastWest, Direction: DirectionOutbound, Status: StatusActive,
			Source: source, Destination: []string{"grp-servers"}, ServiceID: "svc-smb", Action: Action{Access: access}}}
	}

	got := CompileEastWest("t", rule(AccessDeny, "iduser:alice", "idgroup:Contractors"), r)
	if len(got) != 1 {
		t.Fatalf("compiled %d rules, want 1", len(got))
	}
	ew := got[0]
	if !reflect.DeepEqual(ew.SourceUsers, []string{"alice"}) || !reflect.DeepEqual(ew.SourceGroups, []string{"Contractors"}) {
		t.Fatalf("people = users %v groups %v, want [alice] [Contractors]", ew.SourceUsers, ew.SourceGroups)
	}
	if len(ew.SourceDevices) != 0 {
		t.Fatalf("a rule naming only people restricted devices too: %v", ew.SourceDevices)
	}
	if !ew.MatchUnknownPerson {
		t.Fatal("a deny naming people must also apply to a flow whose person is unknown")
	}

	if got := CompileEastWest("t", rule(AccessAuthenticate, "idgroup:Finance"), r); !got[0].MatchUnknownPerson {
		t.Fatal("a sign-in rule naming people must also apply to a flow whose person is unknown")
	}
	if got := CompileEastWest("t", rule(AccessAllow, "idgroup:Finance"), r); got[0].MatchUnknownPerson {
		t.Fatal("an allow naming people must never admit a flow whose person is unknown")
	}

	mixed := CompileEastWest("t", rule(AccessAllow, "grp-clients", "idgroup:Finance"), r)[0]
	if !reflect.DeepEqual(mixed.SourceDevices, []string{"dev-alice", "dev-bob"}) || !reflect.DeepEqual(mixed.SourceGroups, []string{"Finance"}) {
		t.Fatalf("devices and people together = devices %v groups %v", mixed.SourceDevices, mixed.SourceGroups)
	}

	unresolved := CompileEastWest("t", rule(AccessDeny, "grp-unenrolled", "iduser:alice"), r)[0]
	if !reflect.DeepEqual(unresolved.SourceDevices, []string{sourceNoMatchSentinel}) || !reflect.DeepEqual(unresolved.SourceUsers, []string{"alice"}) {
		t.Fatalf("unresolved devices beside a person = devices %q users %v", unresolved.SourceDevices, unresolved.SourceUsers)
	}

	if agent := CompileEastWest("t", rule(AccessAllow, "nhi:agent-1"), r)[0]; !reflect.DeepEqual(agent.SourceDevices, []string{sourceNoMatchSentinel}) || len(agent.SourceUsers)+len(agent.SourceGroups) != 0 {
		t.Fatalf("an agent alone must match nothing on East-West, got %#v", agent)
	}
}

// An Internet Access rule that denies or asks for sign-in for people also applies to a steered flow whose
// person is unknown; an allow does not.
func TestInternetAccessRuleNamingPeopleAppliesToAnUnknownPersonOnlyWhenItRestricts(t *testing.T) {
	compile := func(access string) []string {
		rules := []Rule{{ID: "r", TenantID: "t", Plane: PlaneEgress, Status: StatusActive, Source: []string{"idgroup:Contractors"},
			Destination: []string{SubjectAny}, Action: Action{Access: access}}}
		var unknown []string
		for _, p := range CompileEgressPolicies("t", rules, fakeEgressResolver{}) {
			if _, ok := p.Conditions["steered_person_unknown"]; ok {
				unknown = append(unknown, p.Action.Decision)
			}
		}
		return unknown
	}
	if got := compile(AccessDeny); !reflect.DeepEqual(got, []string{"deny"}) {
		t.Fatalf("deny for people: unknown-person policies %v, want [deny]", got)
	}
	if got := compile(AccessAuthenticate); !reflect.DeepEqual(got, []string{"require_reauthentication"}) {
		t.Fatalf("sign-in for people: unknown-person policies %v, want [require_reauthentication]", got)
	}
	if got := compile(AccessAllow); len(got) != 0 {
		t.Fatalf("allow for people admitted an unknown person: %v", got)
	}
}
