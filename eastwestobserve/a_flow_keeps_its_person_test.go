package eastwestobserve

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A flow records the person a rule naming people sees on it, so the inventory's coverage can be judged as the
// decision judges the flow (0.5.2, parked item A1). The latest sighting names the person, as it names the user.
func TestAFlowKeepsThePersonOfItsLatestSighting(t *testing.T) {
	s := NewStore()
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	s.ObservePerson("t", "dev-1", "WIN-1\\kim", FlowPerson{Subject: " kim ", Source: "corp", Groups: []string{"Eng", "", "Eng", "Ops"}}, "db", "ssh", 22, t0)
	got := s.List("t")
	if len(got) != 1 || got[0].PersonSubject != "kim" || got[0].PersonSource != "corp" || got[0].PersonUnknown || strings.Join(got[0].PersonGroups, ",") != "Eng,Ops" {
		t.Fatalf("person not recorded: %+v", got)
	}
	s.ObservePerson("t", "dev-1", "WIN-1\\kim", FlowPerson{Unknown: true}, "db", "ssh", 22, t0.Add(-time.Minute))
	if got := s.List("t")[0]; got.PersonSubject != "kim" {
		t.Fatalf("an older sighting replaced the person: %+v", got)
	}
	s.ObservePerson("t", "dev-1", "WIN-1\\kim", FlowPerson{Unknown: true, Subject: "", Source: "corp", Groups: []string{"Eng"}}, "db", "ssh", 22, t0.Add(time.Minute))
	if got := s.List("t")[0]; !got.PersonUnknown || got.PersonSubject != "" || got.PersonSource != "" || len(got.PersonGroups) != 0 {
		t.Fatalf("the latest sighting's unknown person was not recorded alone: %+v", got)
	}
	if p := s.Observe("t", "dev-2", "", "db", "ssh", 22, t0); p.PersonUnknown || p.PersonSubject != "" {
		t.Fatalf("a sighting without a person named one: %+v", p)
	}
}

// A report carries the person, normalized as a local sighting is.
func TestAReportedFlowKeepsItsPerson(t *testing.T) {
	s := NewStore()
	now := time.Now().UTC().Truncate(time.Second)
	flow := reportedFlow("db", 1, now, now)
	flow.PersonSubject, flow.PersonSource, flow.PersonGroups = "kim", " corp ", []string{"Ops", "Eng"}
	if _, err := s.ApplyReport(context.Background(), "t", "edge", 1, []FlowObservation{flow}, now); err != nil {
		t.Fatal(err)
	}
	got := s.List("t")
	if len(got) != 1 || got[0].PersonSubject != "kim" || got[0].PersonSource != "corp" || strings.Join(got[0].PersonGroups, ",") != "Eng,Ops" {
		t.Fatalf("reported person: %+v", got)
	}
}
