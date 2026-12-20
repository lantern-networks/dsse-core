package main

import (
	"testing"
	"time"
)

// A DLP finding from a steered device names the person assigned to its OS account (the decision's subject) beside
// the OS account, which stays the finding's user; a finding whose subject is its user names no separate person.
func TestADLPFindingNamesTheAssignedPerson(t *testing.T) {
	emit := func(user, subject string) (string, string) {
		t.Helper()
		config, store := newDLPTestConfig(t)
		dec := dlpDecWithInspect("dec-person", "tenant-a", "", "observe", "my_number")
		dec.UserID, dec.SubjectUserID = stringPtr(user), stringPtr(subject)
		emitEdgeSWGHTTPEgressDLPEvent(t.Context(), config, dec, "dlp_match", "medium", map[string]any{}, time.Now())
		ev := dlpEventByFindingType(store.ListByTenant("tenant-a"), "dlp_match")
		if ev == nil {
			t.Fatal("no DLP event recorded")
		}
		return derefStringPtr(ev.UserID), stringMetadata(ev.Metadata, "dlp_person")
	}
	if user, person := emit(`WIN-1\alice`, "alice-subject"); user != `WIN-1\alice` || person != "alice-subject" {
		t.Fatalf("steered with an assigned person: user %q, person %q", user, person)
	}
	if user, person := emit("bob-subject", "bob-subject"); user != "bob-subject" || person != "" {
		t.Fatalf("subject is the user: user %q, person %q", user, person)
	}
}

// The finding also records the people-directory source of that person (0.5.2): two sources may list one subject for
// two people, and DLP Findings names the one the decision saw.
func TestADLPFindingRecordsThePersonsSource(t *testing.T) {
	config, store := newDLPTestConfig(t)
	dec := dlpDecWithInspect("dec-person-source", "tenant-a", "", "observe", "my_number")
	dec.UserID, dec.SubjectUserID = stringPtr(`WIN-1\kim`), stringPtr("kim")
	if dec.Metadata == nil {
		dec.Metadata = map[string]any{}
	}
	dec.Metadata["person_source"] = "corp"
	emitEdgeSWGHTTPEgressDLPEvent(t.Context(), config, dec, "dlp_match", "medium", map[string]any{}, time.Now())
	ev := dlpEventByFindingType(store.ListByTenant("tenant-a"), "dlp_match")
	if ev == nil {
		t.Fatal("no DLP event recorded")
	}
	if got := stringMetadata(ev.Metadata, "dlp_person_source"); got != "corp" {
		t.Fatalf("the finding's person source = %q, want corp", got)
	}
}
