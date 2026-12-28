package dns

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNamesForAddress(t *testing.T) {
	s, now := NewConntrackStore(), time.Now()
	record := func(tenant, name, ip string, ttl int) {
		s.RecordEdgeAnswer(ObservationRequest{TenantID: tenant, FQDN: name, ResolvedIPs: []string{ip}, TTLSeconds: ttl}, now)
	}
	record("t1", "B.example.", "203.0.113.7", 60)
	record("t1", "short.example", "203.0.113.7", 5)
	record("t1", "a.example", "::ffff:203.0.113.7", 60)
	record("t2", "theirs.example", "203.0.113.7", 60)
	s.Record(ObservationRequest{TenantID: "t1", FQDN: "told.example", ResolvedIPs: []string{"203.0.113.7"}, TTLSeconds: 60}, now)
	names := func(at time.Time) string {
		answered, latest := s.NamesForAddress("t1", "203.0.113.7", at)
		return strings.Join(answered, " ") + "/" + latest
	}
	if got := names(now); got != "a.example b.example short.example/told.example" {
		t.Fatal(got)
	}
	if got := names(now.Add(10 * time.Second)); got != "a.example b.example/told.example" {
		t.Fatal(got)
	}
	if got := names(now.Add(time.Hour)); got != "/" {
		t.Fatal(got)
	}
}

// Both sides of the index hold the same answers, whatever was dropped to stay within the capacity or lapsed.
func TestTheTwoSidesOfTheNameIndexAgree(t *testing.T) {
	s, now := NewConntrackStore(), time.Now()
	s.capacity = 20
	for i := 0; i < 500; i++ {
		s.RecordEdgeAnswer(ObservationRequest{TenantID: "t1", FQDN: fmt.Sprintf("n%d.example", i%37), ResolvedIPs: []string{fmt.Sprintf("203.0.113.%d", i%11), fmt.Sprintf("203.0.113.%d", i%7)}, TTLSeconds: 1 + i%5}, now.Add(time.Duration(i)*time.Second))
		if i%3 == 0 {
			s.LookupAddresses("t1", fmt.Sprintf("n%d.example", i%37), now.Add(time.Duration(i+3)*time.Second))
		}
		byName, byAddress := 0, 0
		for _, set := range s.byName {
			byName += len(set)
		}
		for at, set := range s.byAddress {
			byAddress += len(set)
			for k := range set {
				if _, ok := s.byName[k][strings.TrimPrefix(at, "t1|")]; !ok {
					t.Fatalf("%s has %s, which has no such answer", at, k)
				}
			}
		}
		if byName != byAddress || byName != s.nameAddresses || byName > s.capacity {
			t.Fatalf("step %d: %d by name, %d by address, %d counted", i, byName, byAddress, s.nameAddresses)
		}
	}
}
