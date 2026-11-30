package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// Ninth review, P2, through the config bundle from a control plane on a real PostgreSQL in both forms, to an Edge
// that keeps its ledger in a file. The Edge enrolled a device and was away while the device's organization was
// erased and made again and a device of the same name added to it. The new device is not refused at the Edge as
// the old one, and the old one is not let go of while its registration lasts — through an edit and a disable and
// an enable — nor when the Edge starts again from its file.
func TestARegistrationMadeAgainReachesAnEdgeThroughTheBundle(t *testing.T) {
	for _, form := range []string{"snapshot", "rows"} {
		t.Run(form, func(t *testing.T) {
			db := stateRowTablesForTest(t)
			ctx := context.Background()
			cp := enrolledinventory.NewLedger()
			if form == "rows" {
				cp.KeepNewLedgersAsRows()
			}
			if err := cp.SetPersisterChecked(postgresBlobPersister{db: db, key: "enrolled_inventory"}); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(configBundlePayload{
					Generation: cp.ConfigGeneration(),
					Enrolled:   &enrolledInventoryBundle{Entries: cp.ForTheBundle(), Groups: cp.ListGroups()},
				})
			}))
			defer srv.Close()
			ledgerPath := filepath.Join(t.TempDir(), "enrolled_inventory.json")
			openEdge := func() *enrolledinventory.Ledger {
				store, err := cpStateBlobPersister(ledgerPath, nil, "enrolled_inventory")
				if err != nil {
					t.Fatal(err)
				}
				l := enrolledinventory.NewLedger()
				l.FollowsAControlPlane()
				if err := l.SetPersisterChecked(store); err != nil {
					t.Fatal(err)
				}
				return l
			}
			edge := openEdge()
			src := configBundleSource{url: srv.URL, token: "t", tenantID: "org", interval: time.Hour, client: srv.Client()}
			pull := func() {
				t.Helper()
				p, err := src.fetch(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = src.apply(p, configApplyTargets{enrolled: edge})
			}
			if _, err := cp.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "2026-11-19T01:00:00Z", false); err != nil {
				t.Fatal(err)
			}
			pull()
			if _, _, err := edge.EnrollDeviceForTenantWithMachine("laptop", "org", "", "", "2026-11-19T01:01:00Z", "machine-1"); err != nil {
				t.Fatal(err)
			}
			for _, enabled := range []bool{false, true} {
				if _, err := cp.SetEnabledContext(ctx, "laptop", "org", enabled, "2026-11-19T01:02:00Z"); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := cp.SetGroupContext(ctx, "laptop", "org", "ring-2", "2026-11-19T01:03:00Z"); err != nil {
				t.Fatal(err)
			}
			pull()
			if held, _ := edge.EntryFor("laptop"); held.DeviceEnrolledAt == "" || held.MachineRef != "machine-1" {
				t.Fatalf("the Edge let go of a device it enrolled, for an edit of its registration: %+v", held)
			}
			// The Edge is away for this.
			if _, err := cp.RemoveTenantContext(ctx, "org"); err != nil {
				t.Fatal(err)
			}
			if _, err := cp.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "2026-11-19T02:00:00Z", false); err != nil {
				t.Fatal(err)
			}
			pull()
			for _, l := range []*enrolledinventory.Ledger{edge, openEdge()} {
				if err := l.WouldRefuseEnrolment("laptop", "org", "machine-2"); err != nil {
					t.Fatalf("the device registered again is refused at the Edge: %v", err)
				}
			}
			if _, _, err := edge.EnrollDeviceForTenantWithMachine("laptop", "org", "", "", "2026-11-19T02:01:00Z", "machine-2"); err != nil {
				t.Fatalf("the device registered again could not enrol at the Edge: %v", err)
			}
		})
	}
}
