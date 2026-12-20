package nhi

import (
	"slices"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// The Console limits an account to particular applications by listing them; nothing sets allowlist_enforced. An
// account limited that way still read "not limited to particular apps", so every new account read High.
func TestAnAccountLimitedToListedApplicationsIsNotOverBroad(t *testing.T) {
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	soon := now.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	recent := now.Add(-time.Hour).Format(time.RFC3339)
	base := model.NonHumanIdentity{OwnerUserID: "alice", ExpiresAt: &soon, LastUsedAt: &recent}
	for _, tc := range []struct {
		name      string
		apps      []string
		enforced  bool
		scopes    []string
		overbroad bool
	}{
		{name: "listed applications", apps: []string{"payroll"}, overbroad: false},
		{name: "any application", overbroad: true},
		{name: "an enforced empty list allows none", enforced: true, overbroad: false},
		{name: "a wildcard scope", apps: []string{"payroll"}, scopes: []string{"*"}, overbroad: true},
	} {
		identity := base
		identity.AllowedApplicationIDs, identity.AllowlistEnforced, identity.AllowedScopes = tc.apps, tc.enforced, tc.scopes
		signals, severity := ComputeRiskSignals(identity, now)
		if got := slices.Contains(signals, "scope_overbroad"); got != tc.overbroad {
			t.Fatalf("%s: scope_overbroad=%t, want %t (signals %v)", tc.name, got, tc.overbroad, signals)
		}
		if !tc.overbroad && severity != riskNone {
			t.Fatalf("%s: severity %q, want none for an owned, expiring, used account", tc.name, severity)
		}
	}
}

// A deleted account is kept revoked, whatever the record says, and left out of the administrator's list.
func TestADeletedAccountIsRevokedAndLeftOutOfTheList(t *testing.T) {
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	removed := now.Format(time.RFC3339)
	store := NewStore()
	for _, identity := range []model.NonHumanIdentity{
		{ID: "kept", Name: "Kept", NHIType: "service_account", OwnerUserID: "alice", Status: "active"},
		{ID: "gone", Name: "Gone", NHIType: "service_account", OwnerUserID: "alice", Status: "active", RemovedAt: &removed},
	} {
		saved, err := store.Upsert(t.Context(), identity, "tenant", now)
		if err != nil {
			t.Fatal(err)
		}
		if identity.ID == "gone" && (saved.Status != "revoked" || !Removed(saved)) {
			t.Fatalf("a deleted account was saved as %#v, want revoked and removed", saved)
		}
	}
	list, err := List(t.Context(), store, "tenant", now)
	if err != nil {
		t.Fatal(err)
	}
	if list.Count != 1 || len(list.Identities) != 1 || list.Identities[0].ID != "kept" || list.ActiveCount != 1 {
		t.Fatalf("list = %#v, want only the account that was not deleted", list)
	}
	// The store itself keeps the record, so it travels to every Edge as revoked.
	all, _ := store.List(t.Context(), "tenant")
	if len(all) != 2 {
		t.Fatalf("store holds %d accounts, want the deleted one kept", len(all))
	}
	if reason, _, ok := ValidateRuntimeEvidence(t.Context(), store, model.DecisionRequest{}, "tenant", "gone", now); ok {
		t.Fatalf("a deleted account passed the runtime check (%s)", reason)
	}
}
