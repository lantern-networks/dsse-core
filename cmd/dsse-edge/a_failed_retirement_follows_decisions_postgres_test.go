package main

import (
	"context"
	"errors"
	"testing"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// Eighth review, P1, on a real PostgreSQL in both forms. A retirement failed on one control plane. Another then
// only DESCRIBED a device of the organization — saved its device group, recorded the machine it reported — and
// the first went on refusing it: neither admits anything. Another then disabled it and enabled it again, which
// leaves every field as the retirement read it and is an act that admits; the first follows that.
func TestAFailedRetirementFollowsDecisionsAndNotDescriptions(t *testing.T) {
	for _, form := range []string{"snapshot", "rows"} {
		t.Run(form, func(t *testing.T) {
			db := stateRowTablesForTest(t)
			table := map[string]string{"snapshot": "cp_state_blobs", "rows": "cp_state_rows"}[form]
			ctx := context.Background()
			const registered, later = "2026-11-19T03:04:05Z", "2026-11-19T03:08:05Z"
			open := func() *enrolledinventory.Ledger {
				l := enrolledinventory.NewLedger()
				if form == "rows" {
					l.KeepNewLedgersAsRows()
				}
				if err := l.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
					t.Fatal(err)
				}
				return l
			}
			a := open()
			for id, org := range map[string]string{"device": "target", "elsewhere": "other"} {
				if _, err := a.EnrollGroupForTenantContext(ctx, id, org, org, "", "", registered, false); err != nil {
					t.Fatal(err)
				}
			}
			b := open()
			allow := refuseWritesTo(t, db, table)
			_, err := a.RetireTenantContext(ctx, "target", later)
			allow()
			if err == nil {
				t.Fatal("the premise: the retirement failed")
			}
			if _, _, err := b.SetGroupContext(ctx, "device", "target", "ring-2", later); err != nil {
				t.Fatal(err)
			}
			if err := b.RecordReportedMachineContext(ctx, "device", "target", "machine-1", later); err != nil {
				t.Fatal(err)
			}
			if _, err := a.ReloadFromStore(); err != nil {
				t.Fatal(err)
			}
			if !open().IsAdmitted("device") {
				t.Fatal("the premise: the store holds the device admitted")
			}
			if a.IsAdmitted("device") {
				t.Fatal("a description made elsewhere let a device of a retirement that failed in again")
			}
			for _, enabled := range []bool{false, true} {
				if _, err := b.SetEnabledContext(ctx, "device", "target", enabled, later); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := a.ReloadFromStore(); err != nil {
				t.Fatal(err)
			}
			// Asked of the device itself, before anything is written here: a write reads the whole store, and
			// would hide a reading of what changed that left the device refused (ninth review).
			if !a.IsAdmitted("device") {
				t.Fatal("a device enabled again elsewhere is still refused here")
			}
			for _, d := range [][2]string{{"device", "target"}, {"elsewhere", "other"}} {
				if here, there := a.WouldRefuseEnrolment(d[0], d[1], ""), open().WouldRefuseEnrolment(d[0], d[1], ""); !errors.Is(here, there) && !(here == nil && there == nil) {
					t.Fatalf("%s/%s is answered %v here and %v by a control plane opened now", d[1], d[0], here, there)
				}
			}
			if _, _, err := a.SetKindContext(ctx, "device", "target", "service", later); err != nil {
				t.Fatalf("the organization is still answered as being retired here: %v", err)
			}
		})
	}
}
