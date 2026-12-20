package decision

import (
	"testing"

	"github.com/lantern-networks/dsse-core/model"
)

// On a steered flow a Connector Access rule naming people compares the person assigned to the device's OS
// account. The OS account name the agent reports is a local name, chosen by whoever has an account on the
// device; it must not satisfy a rule written for an IdP person who happens to share it.
func TestConnectorAccessRuleNamingPeopleSeesTheAssignedPerson(t *testing.T) {
	flow := func(edit func(*model.DecisionRequest)) model.DecisionRequest {
		r := model.DecisionRequest{TenantID: "t", Destination: "db.internal", Protocol: "tcp", DestinationPort: 445, TransportDeviceIdentity: "dev-1"}
		edit(&r)
		return r
	}
	allowAlice := EastWestRule{ID: "allow-alice", SourcePeople: []model.PersonRef{{Source: "idp-a", Subject: "alice-subject"}}, Destinations: []string{"db.internal"}, ServiceTransportPorts: map[string][]int{"tcp": {445}}, Mode: "allow"}
	// A rule written before sources were recorded names the subject alone.
	allowAliceAlone := EastWestRule{ID: "allow-alice-alone", SourceUsers: []string{"alice-subject"}, Destinations: []string{"db.internal"}, ServiceTransportPorts: map[string][]int{"tcp": {445}}, Mode: "allow"}
	denyAliceAlone := EastWestRule{ID: "deny-alice-alone", SourceUsers: []string{"alice-subject"}, MatchUnknownPerson: true, Destinations: []string{"db.internal"}, ServiceTransportPorts: map[string][]int{"tcp": {445}}, Mode: "deny"}
	denyAlice := EastWestRule{ID: "deny-alice", SourcePeople: []model.PersonRef{{Source: "idp-a", Subject: "alice-subject"}}, MatchUnknownPerson: true, Destinations: []string{"db.internal"}, ServiceTransportPorts: map[string][]int{"tcp": {445}}, Mode: "deny"}
	denyContractors := EastWestRule{ID: "deny-contractors", SourceGroups: []string{"Contractors"}, MatchUnknownPerson: true, Destinations: []string{"db.internal"}, ServiceTransportPorts: map[string][]int{"tcp": {445}}, Mode: "deny"}
	allowFinance := EastWestRule{ID: "allow-finance", SourceGroups: []string{"Finance"}, Destinations: []string{"db.internal"}, ServiceTransportPorts: map[string][]int{"tcp": {445}}, Mode: "allow"}

	cases := []struct {
		name string
		rule EastWestRule
		req  model.DecisionRequest
		want bool
	}{
		{"the assigned person", allowAlice, flow(func(r *model.DecisionRequest) {
			r.SteeredPersonSubject, r.SteeredPersonSource = "alice-subject", "idp-a"
		}), true},
		{"another assigned person", allowAlice, flow(func(r *model.DecisionRequest) { r.SteeredPersonSubject, r.SteeredPersonSource = "bob-subject", "idp-a" }), false},
		// Review R3-2: another source's person of the same subject is someone else.
		{"the same subject from another source", allowAlice, flow(func(r *model.DecisionRequest) {
			r.SteeredPersonSubject, r.SteeredPersonSource = "alice-subject", "idp-b"
		}), false},
		{"a deny naming the person with their source spares another source's person", denyAlice, flow(func(r *model.DecisionRequest) {
			r.SteeredPersonSubject, r.SteeredPersonSource = "alice-subject", "idp-b"
		}), false},
		{"a subject alone admits no steered person", allowAliceAlone, flow(func(r *model.DecisionRequest) {
			r.SteeredPersonSubject, r.SteeredPersonSource = "alice-subject", "idp-a"
		}), false},
		{"a deny naming a subject alone still reaches every steered person of it", denyAliceAlone, flow(func(r *model.DecisionRequest) {
			r.SteeredPersonSubject, r.SteeredPersonSource = "alice-subject", "idp-b"
		}), true},
		{"a subject alone still names the signed-in user", allowAliceAlone, flow(func(r *model.DecisionRequest) { r.UserID = "alice-subject" }), true},
		{"an OS account named like the person, nobody assigned", allowAlice, flow(func(r *model.DecisionRequest) {
			r.SubjectUserID, r.UserID, r.SteeredPersonUnknown = "alice-subject", "alice-subject", true
		}), false},
		{"an OS account named like the person, someone else assigned", allowAlice, flow(func(r *model.DecisionRequest) {
			r.SubjectUserID, r.SteeredPersonSubject = "alice-subject", "bob-subject"
		}), false},
		// Review R4-2: signed in from a browser, the person is the session's with their source.
		{"a signed-in person off the steered path", allowAlice, flow(func(r *model.DecisionRequest) {
			r.UserID, r.SignedInPersonSubject, r.SignedInPersonSource = "alice-subject", "alice-subject", "idp-a"
		}), true},
		{"the same subject signed in from another source", allowAlice, flow(func(r *model.DecisionRequest) {
			r.UserID, r.SignedInPersonSubject, r.SignedInPersonSource = "alice-subject", "alice-subject", "idp-b"
		}), false},
		{"a signed-in user whose source is not known", allowAlice, flow(func(r *model.DecisionRequest) { r.UserID = "alice-subject" }), false},
		{"a deny naming the person reaches the signed-in subject whose source is not known", denyAlice, flow(func(r *model.DecisionRequest) { r.UserID = "alice-subject" }), true},
		{"the assigned person's group", denyContractors, flow(func(r *model.DecisionRequest) {
			r.SteeredPersonSubject, r.UserGroups = "carol-subject", []string{"Contractors"}
		}), true},
		{"an unknown person meets a deny written for people", denyContractors, flow(func(r *model.DecisionRequest) { r.SteeredPersonUnknown = true }), true},
		{"an unknown person is not admitted by an allow written for people", allowFinance, flow(func(r *model.DecisionRequest) { r.SteeredPersonUnknown = true }), false},
		{"a known person outside the group", denyContractors, flow(func(r *model.DecisionRequest) {
			r.SteeredPersonSubject, r.UserGroups = "dave-subject", []string{"Finance"}
		}), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, got := MatchedEastWestRule([]EastWestRule{c.rule}, c.req)
			if got != c.want {
				t.Fatalf("matched = %t, want %t", got, c.want)
			}
		})
	}
}

// The Internet Access policy conditions read the same person.
func TestInternetAccessPersonConditionsOnASteeredFlow(t *testing.T) {
	steered := model.DecisionRequest{UserID: "alice-subject", SubjectUserID: "alice-subject", SteeredPersonSubject: "bob-subject"}
	if got := fieldValues(steered, "", "user_id"); len(got) != 1 || got[0] != "bob-subject" {
		t.Fatalf("user_id on a steered flow = %v, want only the assigned person", got)
	}
	unknown := model.DecisionRequest{UserID: "alice-subject", SteeredPersonUnknown: true}
	if got := fieldValues(unknown, "", "user_id"); len(got) != 0 {
		t.Fatalf("user_id on a steered flow with no assigned person = %v, want none", got)
	}
	if got := fieldValues(unknown, "", "steered_person_unknown"); len(got) != 1 || got[0] != "true" {
		t.Fatalf("steered_person_unknown = %v, want [true]", got)
	}
	if got := fieldValues(model.DecisionRequest{UserID: "alice-subject"}, "", "user_id"); len(got) != 1 || got[0] != "alice-subject" {
		t.Fatalf("user_id off the steered path = %v, want the signed-in user", got)
	}
}

// Review R3-2: the steered person is read with their source, and a flow says whether it is steered.
func TestInternetAccessReadsTheSteeredPersonWithTheirSource(t *testing.T) {
	steered := model.DecisionRequest{UserID: "alice", SteeredPersonSubject: "alice", SteeredPersonSource: "idp-a"}
	if got := fieldValues(steered, "", "steered_person"); len(got) != 1 || got[0] != SteeredPersonKey("idp-a", "alice") {
		t.Fatalf("steered_person = %v", got)
	}
	if got := fieldValues(steered, "", "steered_flow"); len(got) != 1 || got[0] != "true" {
		t.Fatalf("steered_flow on a steered flow = %v", got)
	}
	if got := fieldValues(model.DecisionRequest{SteeredPersonUnknown: true}, "", "steered_flow"); len(got) != 1 || got[0] != "true" {
		t.Fatalf("steered_flow with an unknown person = %v", got)
	}
	if got := fieldValues(model.DecisionRequest{SteeredPersonUnknown: true}, "", "steered_person"); len(got) != 0 {
		t.Fatalf("steered_person with an unknown person = %v", got)
	}
	// Signed in from a browser: the session's person with the source resolved for them, and never on a steered flow.
	browser := model.DecisionRequest{UserID: "alice", SignedInPersonSubject: "alice", SignedInPersonSource: "idp-a"}
	if got := fieldValues(browser, "", "signed_in_person"); len(got) != 1 || got[0] != SteeredPersonKey("idp-a", "alice") {
		t.Fatalf("signed_in_person = %v", got)
	}
	for _, steeredToo := range []model.DecisionRequest{
		{UserID: "alice", SignedInPersonSubject: "alice", SignedInPersonSource: "idp-a", SteeredPersonUnknown: true},
		{UserID: "alice", SignedInPersonSubject: "alice", SignedInPersonSource: "idp-a", SteeredPersonSubject: "bob", SteeredPersonSource: "idp-a"},
		{UserID: "alice", SignedInPersonSubject: "alice"},
	} {
		if got := fieldValues(steeredToo, "", "signed_in_person"); len(got) != 0 {
			t.Fatalf("signed_in_person on %+v = %v", steeredToo, got)
		}
	}
	signedIn := model.DecisionRequest{UserID: "alice"}
	if got := fieldValues(signedIn, "", "steered_flow"); len(got) != 1 || got[0] != "false" {
		t.Fatalf("steered_flow off the steered path = %v", got)
	}
	if got := fieldValues(signedIn, "", "steered_person"); len(got) != 0 {
		t.Fatalf("steered_person off the steered path = %v", got)
	}
}
