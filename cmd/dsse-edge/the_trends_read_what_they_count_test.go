package main

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/lantern-networks/dsse-core/aiops"
	"github.com/lantern-networks/dsse-core/model"
)

// The trends read only the fields they count. Their report has to be the one the whole decision gives.
func TestTheTrendsAreThoseOfTheWholeDecision(t *testing.T) {
	var whole, read []model.AccessDecision
	for _, line := range []string{
		`{"id":"1","tenant_id":"t","timestamp":"2026-12-29T01:00:00Z","decision":"allow","actor_type":"human","service_family":"web","policy_id":"p1","reason_codes":["policy_matched"],"metadata":{"a":1}}`,
		`{"id":"2","tenant_id":"t","timestamp":"2026-12-29T01:00:01Z","decision":"deny","actor_type":"agent","service_family":null,"policy_id":"p2","reason_codes":["policy_matched","risk_high"]}`,
		`{"id":"3","timestamp":"2026-12-29T01:00:02Z","decision":"require_reauth","reason_codes":null}`,
		`{"id":"4","timestamp":"2026-12-29T01:00:03Z","decision":"","service_family":"","reason_codes":[]}`,
		`{"id":" ","decision":"deny"}`,
		`{"decision":"deny"}`,
		`{"id":"5","decision":7}`,
		`{"id":"6","decision":"deny","reason_codes":[1]}`,
		`{"id":"7","decision":"deny","reason_codes":"risk_high"}`,
	} {
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		var dec model.AccessDecision
		if err := json.Unmarshal([]byte(line), &dec); err == nil && len(dec.ID) > 0 && dec.ID != " " {
			whole = append(whole, dec)
		}
		if dec, ok := accessDecisionFromRow(row); ok {
			read = append(read, dec)
		}
	}
	if len(whole) != 4 {
		t.Fatalf("%d of the rows are decisions", len(whole))
	}
	want, got := aiops.BuildAccessTrendsReport(whole, "t", "now"), aiops.BuildAccessTrendsReport(read, "t", "now")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the trends read %+v, the whole decisions give %+v", got, want)
	}
	for i := range whole {
		if read[i].Timestamp != whole[i].Timestamp || read[i].TenantID != whole[i].TenantID {
			t.Fatalf("row %d: %+v", i, read[i])
		}
	}
}
