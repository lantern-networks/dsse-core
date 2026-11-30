package enrolledinventory

import (
	"context"
	"errors"
	"testing"
)

// Thirteenth review of 2026-11-20, P2: a claim on a device no organization owns yet keeps the organization it was
// taken for. Another organization's release of the same registration and permission does not give it back, nor
// does its report settle it; the organization that took it gives it back.
func TestAClaimIsOfTheOrganizationItWasTakenFor(t *testing.T) {
	ctx := context.Background()
	l := NewLedger()
	made, err := l.EnrollGroupForTenant("printer", "", "", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, reason, err := l.ClaimForAnIssuer(ctx, "org-a", "printer", made.Registration, 0, "t"); !ok || err != nil {
		t.Fatalf("the premise: org-a's claim on a device nobody owns: %v %v", reason, err)
	}
	if err := l.ReleaseForAnIssuer(ctx, "org-b", "printer", made.Registration, 0); err != nil {
		t.Fatal(err)
	}
	if e, _ := l.EntryFor("printer"); e.ClaimedAt == "" || e.ClaimedFor != "org-a" {
		t.Fatalf("another organization gave back org-a's claim: %+v", e)
	}
	zero := 0
	if _, err := l.recordEnrolmentReport("printer", "org-b", "", "", "m-b", "t", MadeUnder{Registration: made.Registration, Grant: &zero}); !errors.Is(err, ErrIdentityClaimedElsewhere) {
		t.Fatalf("another organization's report of org-a's claim: %v", err)
	}
	if e, _ := l.EntryFor("printer"); e.ClaimedAt == "" || e.TenantID != "" || e.DeviceEnrolledAt != "" {
		t.Fatalf("another organization's report settled org-a's claim: %+v", e)
	}
	if err := l.ReleaseForAnIssuer(ctx, "org-a", "printer", made.Registration, 0); err != nil {
		t.Fatal(err)
	}
	if e, _ := l.EntryFor("printer"); e.ClaimedAt != "" || e.ClaimedFor != "" {
		t.Fatalf("org-a could not give back its own claim: %+v", e)
	}
	// An offer at start records whose it is, as a claim does.
	scanner, err := l.EnrollGroupForTenant("scanner", "", "", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := l.RecordClaimsOffered(ctx, []IdentityClaim{{TenantID: "org-a", Identity: "scanner", Registration: scanner.Registration}}, "t"); err != nil || n != 1 {
		t.Fatalf("the premise: org-a's offer: %d %v", n, err)
	}
	if err := l.ReleaseForAnIssuer(ctx, "org-b", "scanner", scanner.Registration, 0); err != nil {
		t.Fatal(err)
	}
	if e, _ := l.EntryFor("scanner"); e.ClaimedAt == "" || e.ClaimedFor != "org-a" {
		t.Fatalf("another organization gave back org-a's offered claim: %+v", e)
	}
	// The claim's organization is not sent to Edges, and is stored only with a claim.
	if _, err := decodeEntryRow("printer", []byte(`{"identity":"printer","enabled":true,"claimed_for":"org-a"}`), enrolledInventoryStateSchemaVersion); err == nil {
		t.Fatal("an organization of no claim was read")
	}
	if ok, _, _, _ := l.ClaimForAnIssuer(ctx, "org-a", "printer", made.Registration, 0, "t"); !ok {
		t.Fatal("the premise: the claim taken again")
	}
	for _, sent := range l.ForTheBundle() {
		if sent.ClaimedFor != "" {
			t.Fatalf("a claim's organization was sent to Edges: %+v", sent)
		}
	}
}

// Thirteenth, sixteenth and eighteenth reviews, for a deployment with no control plane: an erasure takes from the
// issuers' table the claims of the incarnation of the organization its deletion deleted. A claim of the organization
// made again — another incarnation — is not taken with them, whenever it was taken. A failure to take them is said to
// the caller, and the erasure run again takes them; an erasure that names no incarnation takes none; and a claim in
// an incarnation the erasure has closed is refused.
func TestAnErasureTakesTheClaimsOfItsIncarnation(t *testing.T) {
	ctx := context.Background()
	setup := func() (*Ledger, *stubClaimer, context.Context) {
		l := NewLedger()
		table := newStubClaimer()
		table.current["org"] = "first"
		l.SetIdentityClaimer(table)
		for _, id := range []string{"laptop", "phone"} {
			if _, err := l.EnrollGroupForTenant(id, "org", "org", "", "", "t", false); err != nil {
				t.Fatal(err)
			}
			if _, _, err := table.ClaimIdentity(ctx, "org", id, "", 0); err != nil {
				t.Fatal(err)
			}
		}
		// The erasure is of the incarnation the deletion deleted.
		return l, table, ErasingTheIncarnation(ctx, "first")
	}

	l, table, erasing := setup()
	if _, err := l.EnrollGroupForTenant("tablet", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	// Before the table's erasure, the organization is made again — another incarnation — and a name is claimed in it
	// under its first permission.
	table.beforeForget = func() {
		table.beforeForget = nil
		table.current["org"] = "second"
		if ok, _, _ := table.ClaimIdentity(ctx, "org", "tablet", "", 0); !ok {
			t.Fatal("the premise: the name made again is claimed")
		}
	}
	ids, err := l.RemoveTenantContext(erasing, "org")
	if err != nil || len(ids) != 3 {
		t.Fatalf("the erasure: %v %v", ids, err)
	}
	if !table.held["org\x00tablet"] {
		t.Fatal("the claim of the organization made again was taken with the erased incarnation's")
	}
	if table.held["org\x00phone"] || table.held["org\x00laptop"] {
		t.Fatal("the erasure left a claim of the incarnation it erased")
	}
	// The erased incarnation is closed: a claim in it that arrives late is refused.
	table.current["org"] = "first"
	if ok, _, err := table.ClaimIdentity(ctx, "org", "phone", "", 0); ok || err == nil {
		t.Fatal("a claim in an erased incarnation was taken")
	}

	// The table cannot be written: the caller is told, and the erasure run again takes the claims.
	l, table, erasing = setup()
	table.failForget = errors.New("connection refused")
	ids, err = l.RemoveTenantContext(erasing, "org")
	if !errors.Is(err, ErrClaimsNotForgotten) || len(ids) != 2 {
		t.Fatalf("an erasure that left the claims: %v %v", ids, err)
	}
	table.failForget = nil
	if ids, err := l.RemoveTenantContext(erasing, "org"); err != nil || len(ids) != 0 {
		t.Fatalf("the erasure run again: %v %v", ids, err)
	}
	if table.held["org\x00laptop"] || table.held["org\x00phone"] {
		t.Fatal("the erasure run again did not take the claims the first one left")
	}
	if n, counted, err := l.ClaimsAnErasureLeaves(erasing, "org"); n != 0 || !counted || err != nil {
		t.Fatalf("what the erasure leaves: %d %v %v", n, counted, err)
	}

	// A ledger in a store every control plane shares erases the same way.
	shared := NewLedger()
	if err := shared.SetPersisterChecked(&erasureContextStore{}); err != nil {
		t.Fatal(err)
	}
	table = newStubClaimer()
	table.current["org"] = "first"
	shared.SetIdentityClaimer(table)
	if _, err := shared.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := table.ClaimIdentity(ctx, "org", "laptop", "", 0); err != nil {
		t.Fatal(err)
	}
	if ids, err := shared.RemoveTenantContext(ErasingTheIncarnation(ctx, "first"), "org"); err != nil || len(ids) != 1 || table.held["org\x00laptop"] {
		t.Fatalf("an erasure of a shared ledger: %v %v, claim left=%v", ids, err, table.held["org\x00laptop"])
	}

	// A deletion that names no incarnation — of an organization the registry held no record of, re-sent after the
	// erasure completed: the entries go, no claim does, and none is counted.
	l, table, _ = setup()
	none := ErasingTheIncarnation(ctx, "")
	if ids, err := l.RemoveTenantContext(none, "org"); err != nil || len(ids) != 2 {
		t.Fatalf("an erasure that names no incarnation: %v %v", ids, err)
	}
	if !table.held["org\x00laptop"] || !table.held["org\x00phone"] {
		t.Fatal("an erasure that names no incarnation took a claim")
	}
	if _, counted, _ := l.ClaimsAnErasureLeaves(none, "org"); counted {
		t.Fatal("an erasure that names no incarnation counted the claims")
	}
}

// Fourteenth, sixteenth and eighteenth reviews: an erasure run again, or re-sent after it completed, took the claims
// of a moment it made again, and a claim of the organization made again in between was taken as an old one. An
// erasure takes the claims of its incarnation, however often it is run.
func TestAnErasureRunAgainTakesItsIncarnationOnly(t *testing.T) {
	ctx := context.Background()
	l := NewLedger()
	table := newStubClaimer()
	table.current["org"] = "first"
	l.SetIdentityClaimer(table)
	if _, err := l.EnrollGroupForTenant("laptop", "org", "org", "", "", "t", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := table.ClaimIdentity(ctx, "org", "laptop", "", 0); err != nil {
		t.Fatal(err)
	}
	erasing := ErasingTheIncarnation(ctx, "first")
	table.failForget = errors.New("connection refused")
	if _, err := l.RemoveTenantContext(erasing, "org"); !errors.Is(err, ErrClaimsNotForgotten) {
		t.Fatalf("the premise: the claims were not taken: %v", err)
	}
	table.failForget = nil
	// The organization is made again, and a name that held no claim is claimed in it.
	table.current["org"] = "second"
	if ok, _, _ := table.ClaimIdentity(ctx, "org", "tablet", "", 0); !ok {
		t.Fatal("the premise: the name made again is claimed")
	}
	for run := 0; run < 3; run++ {
		if _, err := l.RemoveTenantContext(erasing, "org"); err != nil {
			t.Fatal(err)
		}
	}
	if table.held["org\x00laptop"] || !table.held["org\x00tablet"] {
		t.Fatalf("the erasure run again took laptop=%v tablet=%v; want the erased incarnation's claim only",
			!table.held["org\x00laptop"], !table.held["org\x00tablet"])
	}
	// The deletion of the organization made again is of its own incarnation.
	if _, err := l.RemoveTenantContext(ErasingTheIncarnation(ctx, "second"), "org"); err != nil {
		t.Fatal(err)
	}
	if table.held["org\x00tablet"] {
		t.Fatal("the erasure of the second incarnation left its claim")
	}
}

// Fourteenth review, P2: a claim that named no organization matched every organization. A claim names its
// organization; one taken before claims did is its owner's, and one on a device nobody owns is nobody's to give back
// or settle, until an administrator permits the device to enrol again.
func TestAClaimNamesItsOrganization(t *testing.T) {
	ctx := context.Background()
	l := NewLedger()
	made, err := l.EnrollGroupForTenant("printer", "", "", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _, err := l.ClaimForAnIssuer(ctx, " ", "printer", made.Registration, 0, "t"); ok || !errors.Is(err, errNoOrganization) {
		t.Fatalf("a claim of no organization: %v %v", ok, err)
	}
	if n, err := l.RecordClaimsOffered(ctx, []IdentityClaim{{Identity: "printer", Registration: made.Registration}}, "t"); err != nil || n != 0 {
		t.Fatalf("an offer of no organization was recorded: %d %v", n, err)
	}
	// A claim from before claims named their organization, on a device nobody owns.
	l.mu.Lock()
	e := l.entries["printer"]
	e.ClaimedAt = "t"
	l.entries["printer"] = e
	l.mu.Unlock()
	if err := l.ReleaseForAnIssuer(ctx, "org-a", "printer", made.Registration, 0); err != nil {
		t.Fatal(err)
	}
	zero := 0
	if _, err := l.recordEnrolmentReport("printer", "org-b", "", "", "m", "t", MadeUnder{Registration: made.Registration, Grant: &zero}); !errors.Is(err, ErrIdentityClaimedElsewhere) {
		t.Fatalf("a report settled a claim of nobody's: %v", err)
	}
	if e, _ := l.EntryFor("printer"); e.ClaimedAt == "" {
		t.Fatal("a claim of nobody's was given back")
	}
	if _, _, err := l.AllowReenrolment("printer", "", "t"); err != nil {
		t.Fatal(err)
	}
	e, _ = l.EntryFor("printer")
	if ok, _, reason, _ := l.ClaimForAnIssuer(ctx, "org-a", "printer", e.Registration, e.ReenrolmentNonce, "t"); !ok {
		t.Fatalf("the administrator's permission did not get past it: %v", reason)
	}
}

// Fourteenth review, P2: an organization erased left the claim it took on a device no organization owns, refusing
// every other organization, and its report of that enrolment would still have been recorded. Given to another
// organization by an administrator, such a device kept the claim too.
func TestAClaimGoesWithItsOrganizationAndWithTheDevicesOwner(t *testing.T) {
	ctx := context.Background()
	for _, end := range []string{"the organization is erased", "the device is given to another"} {
		t.Run(end, func(t *testing.T) {
			l := NewLedger()
			made, err := l.EnrollGroupForTenant("printer", "", "", "", "", "t", false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l.EnrollGroupForTenant("kept", "org-x", "org-x", "", "", "t", false); err != nil {
				t.Fatal(err)
			}
			if ok, _, _, err := l.ClaimForAnIssuer(ctx, "org-x", "printer", made.Registration, 0, "t"); !ok || err != nil {
				t.Fatalf("the premise: org-x's claim: %v", err)
			}
			if end == "the organization is erased" {
				if _, err := l.RemoveTenantChecked("org-x"); err != nil {
					t.Fatal(err)
				}
			} else if _, err := l.EnrollGroupForTenant("printer", "org-y", "org-y", "", "", "t", true); err != nil {
				t.Fatal(err)
			}
			e, ok := l.EntryFor("printer")
			if !ok || e.ClaimedAt != "" || e.ClaimedFor != "" || e.ReenrolmentNonce != 1 {
				t.Fatalf("org-x's claim stands: %+v", e)
			}
			zero := 0
			if _, err := l.recordEnrolmentReport("printer", "org-x", "", "", "m-x", "t", MadeUnder{Registration: made.Registration, Grant: &zero}); !errors.Is(err, ErrRegistrationEnded) && !errors.Is(err, ErrIdentityOwnedByAnotherTenant) {
				t.Fatalf("org-x's report of the enrolment its claim was for: %v", err)
			}
			if e, _ := l.EntryFor("printer"); e.DeviceEnrolledAt != "" {
				t.Fatalf("org-x's report was recorded: %+v", e)
			}
		})
	}
}
