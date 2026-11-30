package enrolledinventory

import (
	"context"
	"errors"
	"testing"
)

// Fifteenth review of 2026-11-20, P2: the claim an organization took on a device nobody owns.
//
// An organization being retired took such claims, because only the device's own organization — none — was asked
// whether it was being retired; and a note edited on such a device, left unassigned, took another organization's
// claim off and moved its permission on. The organization that asks is asked too, and the claim is taken off only
// when the device is given to another organization.
func TestAClaimOnADeviceNobodyOwns(t *testing.T) {
	ctx := context.Background()
	unowned := func(t *testing.T) (*Ledger, Entry) {
		t.Helper()
		l := NewLedger()
		e, err := l.EnrollGroupForTenant("printer", "", "", "", "", "t", true)
		if err != nil {
			t.Fatal(err)
		}
		return l, e
	}

	t.Run("an organization being retired takes none", func(t *testing.T) {
		l, e := unowned(t)
		laptop, err := l.EnrollGroupForTenant("laptop", "org-a", "org-a", "", "", "t", false)
		if err != nil {
			t.Fatal(err)
		}
		l.mu.Lock()
		l.beginRetiringLocked("org-a", "t", map[string]Entry{"laptop": laptop}, false)
		l.mu.Unlock()
		if ok, _, reason, err := l.ClaimForAnIssuer(ctx, "org-a", "printer", e.Registration, 0, "t"); ok || err != nil || !errors.Is(reason, ErrOrganizationBeingRetired) {
			t.Fatalf("an organization being retired claimed a device nobody owns: %v %v %v", ok, reason, err)
		}
		if n, err := l.RecordClaimsOffered(ctx, []IdentityClaim{{TenantID: "org-a", Identity: "printer", Registration: e.Registration}}, "t"); n != 0 || err != nil {
			t.Fatalf("an organization being retired had its offered claim recorded: %d %v", n, err)
		}
		if held, _ := l.EntryFor("printer"); held.ClaimedFor != "" {
			t.Fatalf("the device carries a claim of an organization being retired: %q", held.ClaimedFor)
		}
		if ok, _, reason, err := l.ClaimForAnIssuer(ctx, "org-b", "printer", e.Registration, 0, "t"); !ok || reason != nil || err != nil {
			t.Fatalf("another organization was refused with it: %v %v %v", ok, reason, err)
		}
	})

	t.Run("a note edited leaves the claim", func(t *testing.T) {
		l, e := unowned(t)
		if ok, _, reason, err := l.ClaimForAnIssuer(ctx, "org-a", "printer", e.Registration, 0, "t"); !ok || reason != nil || err != nil {
			t.Fatalf("the premise: %v %v %v", ok, reason, err)
		}
		edited, err := l.EnrollGroupForTenant("printer", "", "", "", "a new note", "t", true)
		if err != nil {
			t.Fatal(err)
		}
		if edited.ClaimedFor != "org-a" || edited.ReenrolmentNonce != 0 {
			t.Fatalf("a note edited took the claim off (claimed for %q, permission %d)", edited.ClaimedFor, edited.ReenrolmentNonce)
		}
	})

	t.Run("given to another organization, the claim goes", func(t *testing.T) {
		l, e := unowned(t)
		if ok, _, reason, err := l.ClaimForAnIssuer(ctx, "org-a", "printer", e.Registration, 0, "t"); !ok || reason != nil || err != nil {
			t.Fatalf("the premise: %v %v %v", ok, reason, err)
		}
		given, err := l.EnrollGroupForTenant("printer", "org-b", "org-b", "", "", "t", true)
		if err != nil {
			t.Fatal(err)
		}
		if given.ClaimedFor != "" || given.ReenrolmentNonce != 1 {
			t.Fatalf("given to another organization, the claim stayed (claimed for %q, permission %d)", given.ClaimedFor, given.ReenrolmentNonce)
		}
		// And given to the organization whose claim it was, the claim stands.
		l2, e2 := unowned(t)
		if ok, _, _, _ := l2.ClaimForAnIssuer(ctx, "org-a", "printer", e2.Registration, 0, "t"); !ok {
			t.Fatal("the premise")
		}
		mine, err := l2.EnrollGroupForTenant("printer", "org-a", "org-a", "", "", "t", true)
		if err != nil {
			t.Fatal(err)
		}
		if mine.ClaimedFor != "org-a" || mine.ReenrolmentNonce != 0 {
			t.Fatalf("given to the organization that claimed it, the claim went (claimed for %q, permission %d)", mine.ClaimedFor, mine.ReenrolmentNonce)
		}
	})
}
