package decision

import (
	"testing"

	"github.com/lantern-networks/dsse-core/model"
)

// On a steered flow the record names the person the rules judged: the one assigned to the device's OS account.
// The OS account stays on the record as the user.
func TestTheRecordNamesTheAssignedPerson(t *testing.T) {
	cases := []struct {
		name string
		req  model.DecisionRequest
		want string
	}{
		{"assigned person on a steered flow", model.DecisionRequest{UserID: `PC\alice`, SubjectUserID: `PC\alice`, SteeredPersonSubject: "alice-subject"}, "alice-subject"},
		{"steered flow without an assignment", model.DecisionRequest{UserID: `PC\alice`, SubjectUserID: `PC\alice`, SteeredPersonUnknown: true}, `PC\alice`},
		{"a session's subject off the steered path", model.DecisionRequest{UserID: "u-1", SubjectUserID: "subject-1"}, "subject-1"},
		{"only a user", model.DecisionRequest{UserID: "u-1"}, "u-1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := decisionSubjectUser(c.req); got != c.want {
				t.Fatalf("subject = %q, want %q", got, c.want)
			}
		})
	}
}

// The record keeps the person's source beside the person (0.5.2, parked item A8): a subject is one person only
// within its source. The decision and the access log made from it both carry it; recording only.
func TestTheRecordNamesThePersonsSource(t *testing.T) {
	e := Evaluator{PolicyBundle: model.PolicyBundle{TenantID: "t"}, Policies: []model.Policy{{ID: "allow", TenantID: "t", Status: "active", Priority: 1, Action: model.PolicyAction{Decision: "allow"}}}}
	cases := []struct {
		name string
		req  model.DecisionRequest
		want string
	}{
		{"the assigned person on a steered flow", model.DecisionRequest{UserID: `PC\kim`, SteeredPersonSubject: "kim", SteeredPersonSource: "corp"}, "corp"},
		{"a steered flow without an assignment", model.DecisionRequest{UserID: `PC\kim`, SteeredPersonUnknown: true, SignedInPersonSubject: `PC\kim`, SignedInPersonSource: "corp"}, ""},
		{"the signed-in person", model.DecisionRequest{UserID: "kim", SubjectUserID: "kim", SessionID: "s", SignedInPersonSubject: "kim", SignedInPersonSource: "partner"}, "partner"},
		{"a signed-in person who is not the one the record names", model.DecisionRequest{UserID: "kim", SubjectUserID: "other", SignedInPersonSubject: "kim", SignedInPersonSource: "partner"}, ""},
		{"a person whose source is not known", model.DecisionRequest{UserID: "kim"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.req.TenantID = "t"
			dec := e.Evaluate(c.req)
			got, _ := dec.Metadata["person_source"].(string)
			if got != c.want {
				t.Fatalf("decision person_source = %q, want %q", got, c.want)
			}
			logged, _ := AccessLogFromDecision(dec).Metadata["person_source"].(string)
			if logged != c.want {
				t.Fatalf("access log person_source = %q, want %q", logged, c.want)
			}
		})
	}
}
