package enrolledinventory

import (
	"context"
	"errors"
	"testing"
)

// The control plane and an Edge that follows it, the Edge holding the control plane's inventory.
func controlPlaneAndEdge(t *testing.T) (cp, edge *Ledger, send func()) {
	t.Helper()
	cp, edge = NewLedger(), NewLedger()
	edge.FollowsAControlPlane()
	send = func() {
		t.Helper()
		if err := edge.MergeAuthoritative(cp.ForTheBundle(), "2026-11-19T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	return cp, edge, send
}

func addDevice(t *testing.T, l *Ledger, id, org, now string) Entry {
	t.Helper()
	e, err := l.EnrollGroupForTenant(id, org, org, "", "", now, false)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func enrolAt(t *testing.T, edge *Ledger, id, org, machine, now string) {
	t.Helper()
	if _, _, err := edge.EnrollDeviceForTenantWithMachine(id, org, "", "", now, machine); err != nil {
		t.Fatalf("%q could not enrol at the Edge: %v", id, err)
	}
}

// Ninth review, P2: an Edge that was away while an organization was erased and made again, with a device of the
// same name added to it, kept the old device's enrolment for the new one and refused it as already enrolled. A
// removed identity brought back after a device had enrolled under a later permission did the same: the count of
// permissions starts again after a removal.
func TestAnEdgeAwayWhileANameWasRegisteredAgainEnrolsTheNewDevice(t *testing.T) {
	t.Run("the organization erased and made again", func(t *testing.T) {
		cp, edge, send := controlPlaneAndEdge(t)
		addDevice(t, cp, "laptop", "org", "2026-11-19T01:00:00Z")
		send()
		enrolAt(t, edge, "laptop", "org", "machine-1", "2026-11-19T01:01:00Z")
		// The Edge is away for all of this.
		if _, err := cp.RemoveTenantChecked("org"); err != nil {
			t.Fatal(err)
		}
		addDevice(t, cp, "laptop", "org", "2026-11-19T02:00:00Z")
		send()
		if err := edge.WouldRefuseEnrolment("laptop", "org", "machine-2"); err != nil {
			t.Fatalf("the new device is refused at the Edge before it enrols: %v", err)
		}
		enrolAt(t, edge, "laptop", "org", "machine-2", "2026-11-19T02:01:00Z")
	})
	t.Run("the identity removed and brought back", func(t *testing.T) {
		cp, edge, send := controlPlaneAndEdge(t)
		addDevice(t, cp, "laptop", "org", "2026-11-19T01:00:00Z")
		for i := 0; i < 2; i++ {
			if _, _, err := cp.AllowReenrolment("laptop", "org", "2026-11-19T01:00:00Z"); err != nil {
				t.Fatal(err)
			}
		}
		send()
		enrolAt(t, edge, "laptop", "org", "machine-1", "2026-11-19T01:01:00Z")
		if _, err := cp.RemoveChecked("laptop", "2026-11-19T01:30:00Z"); err != nil {
			t.Fatal(err)
		}
		send()
		if edge.IsAdmitted("laptop") {
			t.Fatal("the premise: the removal reached the Edge")
		}
		if _, _, err := cp.AllowReenrolment("laptop", "org", "2026-11-19T02:00:00Z"); err != nil {
			t.Fatal(err)
		}
		send()
		if err := edge.WouldRefuseEnrolment("laptop", "org", "machine-2"); err != nil {
			t.Fatalf("an identity brought back from a removal is refused at the Edge: %v", err)
		}
	})
}

// What an Edge knows of a device it enrolled stays through everything else done to its registration: a change of
// group or kind, the machine reported, a disable and an enable again. Each of them renews or keeps the decision,
// and none of them is a new registration.
func TestWhatAnEdgeKnowsOfADeviceStaysThroughEditsOfItsRegistration(t *testing.T) {
	cp, edge, send := controlPlaneAndEdge(t)
	made := addDevice(t, cp, "laptop", "org", "2026-11-19T01:00:00Z")
	send()
	enrolAt(t, edge, "laptop", "org", "machine-1", "2026-11-19T01:01:00Z")
	edits := []struct {
		what string
		do   func() error
	}{
		{"group", func() error { _, _, err := cp.SetGroup("laptop", "ring-2", "t"); return err }},
		{"kind", func() error { _, _, err := cp.SetKind("laptop", KindService, "t"); return err }},
		{"machine", func() error { return cp.RecordReportedMachine("laptop", "machine-1", "t") }},
		{"disabled", func() error { _, err := cp.SetEnabledChecked("laptop", false, "t"); return err }},
		{"enabled again", func() error { _, err := cp.SetEnabledChecked("laptop", true, "t"); return err }},
		{"registered again while enabled", func() error {
			_, err := cp.EnrollGroupForTenant("laptop", "org", "org", "ring-3", "a note", "t", false)
			return err
		}},
	}
	for _, edit := range edits {
		if err := edit.do(); err != nil {
			t.Fatalf("%s: %v", edit.what, err)
		}
		send()
		held, _ := edge.EntryFor("laptop")
		if held.DeviceEnrolledAt == "" || held.MachineRef != "machine-1" {
			t.Fatalf("after the control plane's %s, the Edge let go of the device it enrolled: %+v", edit.what, held)
		}
		want := ErrDifferentMachineSameName
		if edit.what == "disabled" {
			want = ErrIdentityDisabled
		}
		if err := edge.WouldRefuseEnrolment("laptop", "org", "machine-2"); !errors.Is(err, want) {
			t.Fatalf("after the control plane's %s, another machine may enrol by the name at the Edge: %v", edit.what, err)
		}
	}
	if now, _ := cp.EntryFor("laptop"); now.Registration != made.Registration || now.Decision == made.Decision {
		t.Fatalf("the edits changed the registration (%q → %q), or no act admitted since", made.Registration, now.Registration)
	}
}

// A device an Edge enrols before the control plane has named it — the control plane added it a moment ago and
// has not sent it, or learns of it from the Edge's report — keeps its enrolment and machine at the Edge when the
// control plane's entry arrives, and the Edge holds the control plane's name for it from then on.
func TestADeviceEnrolledBeforeTheControlPlaneNamedItKeepsItsEnrolment(t *testing.T) {
	for _, added := range []bool{true, false} {
		cp, edge, send := controlPlaneAndEdge(t)
		if added {
			addDevice(t, cp, "laptop", "org", "2026-11-19T01:00:00Z")
		}
		enrolAt(t, edge, "laptop", "org", "machine-1", "2026-11-19T01:01:00Z")
		if held, _ := edge.EntryFor("laptop"); held.Registration != "" {
			t.Fatalf("an Edge named a registration: %q", held.Registration)
		}
		if !added {
			// The control plane learns of it from the claim the Edge's issuer takes, which registers the name, and
			// then from its report (fifteenth review: a report alone registers nothing).
			_, named, reason, err := cp.ClaimForAnIssuer(context.Background(), "org", "laptop", "", 0, "2026-11-19T01:00:30Z")
			if err != nil || reason != nil {
				t.Fatal(err, reason)
			}
			zero := 0
			if _, err := cp.recordEnrolmentReport("laptop", "org", "", "", "machine-1", "2026-11-19T01:02:00Z", MadeUnder{Registration: named, Grant: &zero}); err != nil {
				t.Fatal(err)
			}
		}
		send()
		held, _ := edge.EntryFor("laptop")
		named, _ := cp.EntryFor("laptop")
		if held.DeviceEnrolledAt == "" || held.MachineRef != "machine-1" {
			t.Fatalf("(added first: %v) the Edge let go of a device it enrolled: %+v", added, held)
		}
		if named.Registration == "" || held.Registration != named.Registration {
			t.Fatalf("(added first: %v) the Edge holds %q for the control plane's %q", added, held.Registration, named.Registration)
		}
	}
}

// A registration is named where an identity is made — created, or brought back from a removal — by a ledger that
// does not follow a control plane, and nowhere else; a removal keeps it; a seeded identity has none; a stored one
// that is not a mark is refused.
func TestARegistrationIsNamedWhereAnIdentityIsMade(t *testing.T) {
	cp, edge, _ := controlPlaneAndEdge(t)
	made := addDevice(t, cp, "laptop", "org", "t")
	if !isMark(made.Registration) {
		t.Fatalf("a control plane made an identity and named no registration: %q", made.Registration)
	}
	if e := addDevice(t, edge, "phone", "org", "t"); e.Registration != "" {
		t.Fatalf("an Edge named a registration: %q", e.Registration)
	}
	if _, _, err := cp.AllowReenrolment("laptop", "org", "t"); err != nil {
		t.Fatal(err)
	}
	if e, _ := cp.EntryFor("laptop"); e.Registration != made.Registration {
		t.Fatal("permitting a device to enrol again made a new registration")
	}
	tomb, err := cp.RemoveChecked("laptop", "t")
	if err != nil || tomb.Registration != made.Registration {
		t.Fatalf("a removal did not keep the registration it ends: %+v, %v", tomb, err)
	}
	back, _, err := cp.AllowReenrolment("laptop", "org", "t")
	if err != nil || !isMark(back.Registration) || back.Registration == made.Registration {
		t.Fatalf("an identity brought back from a removal is the old registration: %+v, %v", back, err)
	}
	seeded := NewLedger()
	seeded.SeedFromStatic(map[string]struct{}{"server": {}}, "t")
	if e, _ := seeded.EntryFor("server"); e.Registration != "" {
		t.Fatalf("a seeded identity named a registration: %q", e.Registration)
	}
	for _, bad := range []string{"0123456789ABCDEF", "short", "0123456789abcdef0"} {
		raw := []byte(`{"identity":"laptop","enabled":true,"registration":"` + bad + `"}`)
		if _, err := decodeEntryRow("laptop", raw, enrolledInventoryStateSchemaVersion); err == nil {
			t.Fatalf("a stored registration %q was read", bad)
		}
	}
	raw := []byte(`{"identity":"laptop","enabled":true,"registration":"` + made.Registration + `"}`)
	if e, err := decodeEntryRow("laptop", raw, enrolledInventoryStateSchemaVersion); err != nil || e.Registration != made.Registration {
		t.Fatalf("a stored registration was not read: %+v, %v", e, err)
	}
}

// An entry of another organization is not the same registration, whatever it names.
func TestAnotherOrganizationsEntryIsAnotherRegistration(t *testing.T) {
	cp, edge, send := controlPlaneAndEdge(t)
	addDevice(t, cp, "laptop", "org", "t")
	send()
	enrolAt(t, edge, "laptop", "org", "machine-1", "t")
	held, _ := edge.EntryFor("laptop")
	moved := held
	moved.TenantID, moved.DeviceEnrolledAt, moved.MachineRef = "other", "", ""
	if err := edge.MergeAuthoritative([]Entry{moved}, "t"); err != nil {
		t.Fatal(err)
	}
	if e, _ := edge.EntryFor("laptop"); e.DeviceEnrolledAt != "" || e.MachineRef != "" {
		t.Fatalf("an enrolment in one organization was kept for an entry of another: %+v", e)
	}
}

// A ledger that takes a control plane's inventory follows it from then on, though nothing told it so at start;
// and a ledger that follows names no registration in a write made against a shared store either, as rows or as
// a snapshot.
func TestALedgerThatFollowsNamesNoRegistration(t *testing.T) {
	merged := NewLedger()
	if err := merged.MergeAuthoritative(nil, "t"); err != nil {
		t.Fatal(err)
	}
	if e := addDevice(t, merged, "phone", "org", "t"); e.Registration != "" {
		t.Fatalf("a ledger that took a control plane's inventory named a registration: %q", e.Registration)
	}
	for _, asRows := range []bool{true, false} {
		_, open := sharedLedgers(t, asRows)
		l := open()
		l.FollowsAControlPlane()
		e, err := l.EnrollGroupForTenantContext(context.Background(), "phone", "org", "org", "", "", "t", false)
		if err != nil || e.Registration != "" {
			t.Fatalf("(rows: %v) a ledger that follows named a registration in a shared store: %+v, %v", asRows, e, err)
		}
		if named, err := open().EnrollGroupForTenantContext(context.Background(), "tablet", "org", "org", "", "", "t", false); err != nil || !isMark(named.Registration) {
			t.Fatalf("(rows: %v) a control plane named no registration in a shared store: %+v, %v", asRows, named, err)
		}
	}
}

// An Edge that was sent an organization's retirement — its devices shown removed — and then nothing until the
// organization was made again holds the removed devices under the registrations they ended, and lets their
// enrolments go when the same names are registered again.
func TestAnEdgeThatSawARetirementLetsGoWhenTheNameIsRegisteredAgain(t *testing.T) {
	_, open := sharedLedgers(t, true)
	cp, edge := open(), NewLedger()
	edge.FollowsAControlPlane()
	send := func() {
		t.Helper()
		if err := edge.MergeAuthoritative(cp.ForTheBundle(), "t"); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if _, err := cp.EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "2026-11-19T01:00:00Z", false); err != nil {
		t.Fatal(err)
	}
	send()
	enrolAt(t, edge, "laptop", "org", "machine-1", "2026-11-19T01:01:00Z")
	if _, err := cp.RetireTenantContext(ctx, "org", "2026-11-19T01:30:00Z"); err != nil {
		t.Fatal(err)
	}
	send()
	if held, _ := edge.EntryFor("laptop"); !held.isTombstone() {
		t.Fatalf("the premise: the Edge was sent the device retired: %+v", held)
	}
	if _, err := cp.RemoveTenantContext(ctx, "org"); err != nil {
		t.Fatal(err)
	}
	if _, err := open().EnrollGroupForTenantContext(ctx, "laptop", "org", "org", "", "", "2026-11-19T02:00:00Z", false); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.ReloadFromStore(); err != nil {
		t.Fatal(err)
	}
	send()
	if err := edge.WouldRefuseEnrolment("laptop", "org", "machine-2"); err != nil {
		t.Fatalf("the device registered again after a retirement the Edge saw is refused there: %v", err)
	}
}

// namingClaimer is a control plane that names the registration a claim is taken under.
type namingClaimer struct {
	stubClaimer
	name string
	sent []string
}

func (n *namingClaimer) ClaimIdentity(ctx context.Context, tenantID, identity, registration string, grant int) (bool, string, error) {
	n.sent = append(n.sent, registration)
	ok, _, err := n.stubClaimer.ClaimIdentity(ctx, tenantID, identity, registration, grant)
	return ok, n.name, err
}

// Tenth review: an Edge sends the registration it holds with the claim, and keeps the one the control plane names
// for it, so that what it reports is recorded on that registration.
func TestAnEdgeKeepsTheRegistrationTheClaimWasTakenUnder(t *testing.T) {
	cp, edge, send := controlPlaneAndEdge(t)
	made := addDevice(t, cp, "laptop", "org", "t")
	send()
	claim := &namingClaimer{stubClaimer: *newStubClaimer(), name: made.Registration}
	edge.SetIdentityClaimer(claim)
	issued, _, err := edge.EnrollDeviceForTenantWithMachine("laptop", "org", "", "", "t", "machine-1")
	if err != nil {
		t.Fatal(err)
	}
	if claim.sent[0] != made.Registration || issued.Registration != made.Registration {
		t.Fatalf("sent %q, kept %q; the registration is %q", claim.sent[0], issued.Registration, made.Registration)
	}
	// A name the Edge was not told of: it sends none, and keeps the one named.
	claim.name = "fedcba9876543210"
	issued, _, err = edge.EnrollDeviceForTenantWithMachine("phone", "org", "", "", "t", "machine-2")
	if err != nil {
		t.Fatal(err)
	}
	if claim.sent[1] != "" || issued.Registration != "fedcba9876543210" || issued.DeviceEnrolledNonce != 0 {
		t.Fatalf("sent %q, kept %+v", claim.sent[1], issued)
	}
}
