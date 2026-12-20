package policyrule

import (
	"reflect"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/model"
)

// Review R3-2 (2026-12-18). A rule named a person by subject alone, and two identity providers of one organization
// can each list a subject for a different person. A rule now names a person with the source that lists them.

func TestARulesPeopleMustBeNamedInItsSource(t *testing.T) {
	base := func(people ...model.PersonRef) Rule {
		return Rule{ID: "r", TenantID: "t", Plane: PlaneEgress, Status: StatusActive, Source: []string{"iduser:alice", "idgroup:Eng"},
			Destination: []string{SubjectAny}, Action: Action{Access: AccessAllow}, People: people}
	}
	for name, c := range map[string]struct {
		people []model.PersonRef
		ok     bool
	}{
		"none (a rule written before sources were recorded)": {nil, true},
		"the person with their source":                       {[]model.PersonRef{{Source: "idp-a", Subject: "alice"}}, true},
		"the same subject from two sources":                  {[]model.PersonRef{{Source: "idp-a", Subject: "alice"}, {Source: "idp-b", Subject: "alice"}}, true},
		"a subject the source does not name":                 {[]model.PersonRef{{Source: "idp-a", Subject: "bob"}}, false},
		"no source":                                          {[]model.PersonRef{{Source: " ", Subject: "alice"}}, false},
		"no subject":                                         {[]model.PersonRef{{Source: "idp-a", Subject: ""}}, false},
		"named twice":                                        {[]model.PersonRef{{Source: "idp-a", Subject: "alice"}, {Source: "idp-a", Subject: " alice "}}, false},
	} {
		r := base(c.people...)
		if err := r.normalizeAndValidate(); (err == nil) != c.ok {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	// Any names nobody, so it can carry no people.
	r := base(model.PersonRef{Source: "idp-a", Subject: "alice"})
	r.Source = []string{SubjectAny}
	if err := r.normalizeAndValidate(); err == nil {
		t.Fatal("Any with people was accepted")
	}
}

func TestConnectorAccessCompilesAPersonWithTheirSource(t *testing.T) {
	r := fakeEWResolver{dest: map[string][]string{"grp-servers": {"db.internal"}}, proto: map[string]map[string][]int{"svc-smb": {"tcp": {445}}}}
	rule := func(access string, people []model.PersonRef, source ...string) Rule {
		return Rule{ID: "r", TenantID: "t", Plane: PlaneEastWest, Direction: DirectionOutbound, Status: StatusActive,
			Source: source, Destination: []string{"grp-servers"}, ServiceID: "svc-smb", Action: Action{Access: access}, People: people}
	}
	got := CompileEastWest("t", []Rule{rule(AccessAllow, []model.PersonRef{{Source: "idp-a", Subject: "alice"}}, "iduser:alice", "iduser:bob")}, r)[0]
	if !reflect.DeepEqual(got.SourcePeople, []model.PersonRef{{Source: "idp-a", Subject: "alice"}}) || !reflect.DeepEqual(got.SourceUsers, []string{"bob"}) {
		t.Fatalf("people %v, subjects alone %v", got.SourcePeople, got.SourceUsers)
	}
	if got.MatchUnknownPerson {
		t.Fatal("an allow must never admit an unknown person")
	}
	if deny := CompileEastWest("t", []Rule{rule(AccessDeny, []model.PersonRef{{Source: "idp-a", Subject: "alice"}}, "iduser:alice")}, r)[0]; !deny.MatchUnknownPerson || len(deny.SourceDevices) != 0 {
		t.Fatalf("a deny naming only a person with their source: %+v", deny)
	}
	// On a steered flow, the allow admits that source's person only.
	steered := func(source string) model.DecisionRequest {
		return model.DecisionRequest{Destination: "db.internal", Protocol: "tcp", DestinationPort: 445, SteeredPersonSubject: "alice", SteeredPersonSource: source}
	}
	if _, ok := decision.MatchedEastWestRule([]decision.EastWestRule{got}, steered("idp-a")); !ok {
		t.Fatal("the person the rule names was not admitted")
	}
	if _, ok := decision.MatchedEastWestRule([]decision.EastWestRule{got}, steered("idp-b")); ok {
		t.Fatal("another source's person of the same subject was admitted")
	}
}

func TestInternetAccessCompilesAPersonWithTheirSource(t *testing.T) {
	compile := func(access string, people []model.PersonRef, source ...string) []map[string]any {
		rules := []Rule{{ID: "r", TenantID: "t", Plane: PlaneEgress, Status: StatusActive, Source: source, Destination: []string{SubjectAny},
			Action: Action{Access: access}, People: people}}
		var out []map[string]any
		for _, p := range CompileEgressPolicies("t", rules, fakeEgressResolver{}) {
			out = append(out, p.Conditions)
		}
		return out
	}
	has := func(conds []map[string]any, want map[string]any) bool {
		for _, c := range conds {
			match := len(c) >= len(want)
			for k, v := range want {
				match = match && reflect.DeepEqual(c[k], v)
			}
			if match {
				return true
			}
		}
		return false
	}
	steeredOnly := []any{"false"}

	allow := compile(AccessAllow, []model.PersonRef{{Source: "idp-a", Subject: "alice"}}, "iduser:alice")
	if !has(allow, map[string]any{"steered_person": []any{decision.SteeredPersonKey("idp-a", "alice")}}) {
		t.Fatalf("no steered person condition: %v", allow)
	}
	// Signed in from a browser, an allow admits the session's person only when subject and source agree (R4-2).
	if !has(allow, map[string]any{"signed_in_person": []any{decision.SteeredPersonKey("idp-a", "alice")}}) {
		t.Fatalf("no signed-in person condition: %v", allow)
	}
	for _, c := range allow {
		if _, ok := c["user_id"]; ok {
			t.Fatalf("an allow naming a person with their source matches a subject alone: %v", c)
		}
	}
	// A deny for the person reaches the subject of a browser sign-in, and on a steered device the person or an
	// unknown person.
	denyPerson := compile(AccessDeny, []model.PersonRef{{Source: "idp-a", Subject: "alice"}}, "iduser:alice")
	if !has(denyPerson, map[string]any{"user_id": []any{"alice"}, "steered_flow": steeredOnly}) ||
		!has(denyPerson, map[string]any{"steered_person": []any{decision.SteeredPersonKey("idp-a", "alice")}}) ||
		!has(denyPerson, map[string]any{"steered_person_unknown": []any{"true"}}) {
		t.Fatalf("a deny naming a person with their source: %v", denyPerson)
	}
	for _, c := range denyPerson {
		if _, ok := c["signed_in_person"]; ok {
			t.Fatalf("a deny waits for the signed-in person's source: %v", c)
		}
		if _, ok := c["user_id"]; ok && c["steered_flow"] == nil {
			t.Fatalf("a deny naming a person with their source matches any steered person of the subject: %v", c)
		}
	}

	// A subject named alone: an allow admits signed-in users only; a deny still reaches steered flows.
	if legacy := compile(AccessAllow, nil, "iduser:alice"); !has(legacy, map[string]any{"user_id": []any{"alice"}, "steered_flow": steeredOnly}) || len(legacy) != 1 {
		t.Fatalf("an allow naming a subject alone: %v", legacy)
	}
	deny := compile(AccessDeny, nil, "iduser:alice")
	foundAnyFlow := false
	for _, c := range deny {
		if reflect.DeepEqual(c["user_id"], []any{"alice"}) && c["steered_flow"] == nil {
			foundAnyFlow = true
		}
	}
	if !foundAnyFlow || !has(deny, map[string]any{"steered_person_unknown": []any{"true"}}) {
		t.Fatalf("a deny naming a subject alone: %v", deny)
	}
	if strings.Contains(decision.SteeredPersonKey(" idp-a ", " alice "), " ") {
		t.Fatal("the key keeps spaces")
	}
}
