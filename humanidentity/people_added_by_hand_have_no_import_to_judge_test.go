package humanidentity

import (
	"context"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// A tenant whose people were all added by hand read "unknown" forever: their source, "manual", has no import, and
// a source without an import was judged as one that never imported. It reads "manual_only" now, and people added
// by hand beside an import no longer hold that import's tenant at "unknown".
func TestPeopleAddedByHandHaveNoImportToJudge(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	const tenant = "tenant_lab_001"
	store := NewHumanIdentityDirectoryStore()
	for _, id := range []string{"alice", "bob"} {
		if _, err := store.Upsert(ctx, model.HumanIdentity{ID: id, Subject: id, Source: "manual", Status: "active"}, tenant, now); err != nil {
			t.Fatal(err)
		}
	}
	health, err := HumanIdentityDirectorySourceHealth(ctx, store, tenant, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if health.Status != HumanIdentitySourceHealthManualOnly || len(health.Reasons) != 0 || health.SourceCount != 1 {
		t.Fatalf("only people added by hand: %#v, want manual_only with no reasons", health)
	}
	if got := health.Sources[0]; got.Source != "manual" || got.Status != HumanIdentitySourceHealthManual || len(got.Reasons) != 0 || got.Total != 2 {
		t.Fatalf("the hand-added source: %#v, want status manual, two people, no reasons", got)
	}

	// An import beside them is judged on its own: fresh, the tenant reads ok.
	if _, err := HumanIdentityDirectoryImport(ctx, store, HumanIdentityDirectoryImportRequest{Source: "hr", Identities: []model.HumanIdentity{{ID: "carol", Subject: "carol", Status: "active"}}}, tenant, now); err != nil {
		t.Fatal(err)
	}
	health, err = HumanIdentityDirectorySourceHealth(ctx, store, tenant, now.Add(time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if health.Status != "ok" || len(health.Reasons) != 0 || health.SourceCount != 2 {
		t.Fatalf("a fresh import beside people added by hand: %#v, want ok", health)
	}
	// And stale, it reads degraded for the import, not for the people added by hand.
	health, err = HumanIdentityDirectorySourceHealth(ctx, store, tenant, now.Add(48*time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if health.Status != "degraded" || len(health.Reasons) != 1 || health.Reasons[0] != "source_observation_stale" {
		t.Fatalf("a stale import beside people added by hand: %#v, want degraded for the stale import only", health)
	}

	// A source policy named "manual" describes an import source, which is judged like any other.
	configured := NewHumanIdentityDirectoryStore()
	if _, err := configured.Upsert(ctx, model.HumanIdentity{ID: "dave", Subject: "dave", Source: "manual", Status: "active"}, tenant, now); err != nil {
		t.Fatal(err)
	}
	if _, err := HumanIdentityDirectoryUpsertSourcePolicy(ctx, configured, tenant, HumanIdentitySourcePolicy{Source: "manual", ConnectorType: "manual", Enabled: true}, now); err != nil {
		t.Fatal(err)
	}
	health, err = HumanIdentityDirectorySourceHealth(ctx, configured, tenant, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if health.Status == HumanIdentitySourceHealthManualOnly || health.Sources[0].Status == HumanIdentitySourceHealthManual {
		t.Fatalf("a configured source named manual: %#v, want it judged as an import source", health)
	}
}
