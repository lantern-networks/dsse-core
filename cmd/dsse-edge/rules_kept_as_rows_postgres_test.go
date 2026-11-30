package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/lantern-networks/dsse-core/policyrule"
)

// In a real database: rules never written are kept as rows from the first write, one rule stores one row, and
// every control plane holds the same rules whichever of them wrote.
func TestOneRuleIsOneRowInTheDatabase(t *testing.T) {
	db := stateRowTablesForTest(t)
	open := func() *policyrule.Store {
		s := policyrule.NewStore()
		s.KeepNewRulesAsRows()
		if err := s.SetPersister(postgresBlobPersister{db: db, key: "policy_rules"}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	rule := func(tenant, name string) policyrule.Rule {
		return policyrule.Rule{TenantID: tenant, Name: name, Plane: policyrule.PlaneEgress, Status: policyrule.StatusActive,
			Source: []string{policyrule.SubjectAny}, Destination: []string{policyrule.SubjectAny},
			Action: policyrule.Action{Access: policyrule.AccessAllow, Inspection: policyrule.InspectionBypass}}
	}
	leader, standby := open(), open()
	ids := map[string]bool{}
	for i := 0; i < 50; i++ {
		r, err := leader.Upsert(rule("tenant_x", fmt.Sprintf("rule %d", i)))
		if err != nil {
			t.Fatal(err)
		}
		ids[r.ID] = true
	}
	if leader.KeptAs() != "rows" {
		t.Fatalf("after its first write the rules are kept as %q", leader.KeptAs())
	}
	version := func() int {
		return countOf(t, db, `SELECT version FROM cp_state_row_stores WHERE store_key='policy_rules'`)
	}
	before := version()
	r, err := standby.Upsert(rule("tenant_y", "from the standby"))
	if err != nil {
		t.Fatal(err)
	}
	if ids[r.ID] {
		t.Fatalf("the standby gave its rule an id the leader had used: %s", r.ID)
	}
	if after := version(); after != before+1 {
		t.Fatalf("the version went from %d to %d for one rule", before, after)
	} else if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='policy_rules' AND version=$1`, after); got != 1 {
		t.Fatalf("one rule wrote %d rows", got)
	}
	if ok, err := standby.Delete("tenant_x", firstKey(ids)); err != nil || !ok {
		t.Fatalf("delete: %v %v", ok, err)
	}
	for _, s := range []*policyrule.Store{leader, standby, open()} {
		if err := s.RefreshShared(); err != nil {
			t.Fatal(err)
		}
		if x, y := len(s.List("tenant_x", "")), len(s.List("tenant_y", "")); x != 49 || y != 1 || s.KeptAs() != "rows" {
			t.Fatalf("a control plane holds %d and %d rules, kept as %q", x, y, s.KeptAs())
		}
	}
	// Erasing an organization leaves no row of it, not even the note of the rule removed above.
	if n, err := leader.RemoveTenantChecked("tenant_x"); err != nil || n != 49 {
		t.Fatalf("erasing removed %d: %v", n, err)
	}
	if got := countOf(t, db, `SELECT count(*) FROM cp_state_rows WHERE store_key='policy_rules' AND tenant_id='tenant_x'`); got != 0 {
		t.Fatalf("%d rows of the erased organization remain", got)
	}
	if err := standby.RefreshShared(); err != nil || len(standby.List("tenant_x", "")) != 0 || len(standby.List("tenant_y", "")) != 1 {
		t.Fatalf("after the erasure the standby holds %d and %d (%v)", len(standby.List("tenant_x", "")), len(standby.List("tenant_y", "")), err)
	}
	// The snapshot is lost while the rows hold rules: no control plane starts on it as empty.
	if _, err := db.Exec(`UPDATE cp_state_blobs SET payload=$1 WHERE store_key='policy_rules'`, []byte(" {} ")); err != nil {
		t.Fatal(err)
	}
	if err := policyrule.NewStore().SetPersister(postgresBlobPersister{db: db, key: "policy_rules"}); !errors.Is(err, policyrule.ErrPersistence) {
		t.Fatalf("a control plane started on an empty snapshot beside rules held as rows: %v", err)
	}
}

func firstKey(m map[string]bool) string {
	for k := range m {
		return k
	}
	return ""
}
