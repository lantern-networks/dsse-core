package enrolledinventory

import (
	"context"
	"testing"
)

// An enrolment records whether it was a Connector's, of which Site, or a device's — locally and from a report —
// a permission to enrol again clears it for the enrolment it permits, an Edge keeps its own while the authority
// has not heard of it, and what the authority holds is what an Edge is sent.
func TestAnEnrolmentRecordsWhatEnrolled(t *testing.T) {
	as := func(l *Ledger, id string) (string, bool) {
		t.Helper()
		e, ok := l.EntryFor(id)
		if !ok {
			t.Fatalf("%s is not in the ledger", id)
		}
		return e.EnrolledAsConnectorOf(), e.EnrolledAsDevice()
	}
	l := NewLedger()
	if _, _, err := l.EnrollForTenantAs("conn-1", "org", "", ConnectorEnrolmentNote("honsha"), "t1", "", "", "honsha"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.EnrollForTenantAs("laptop", "org", "", "enrolled with a token", "t1", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if site, device := as(l, "conn-1"); site != "honsha" || device {
		t.Fatalf("a Connector's enrolment is recorded as (%q, device %v)", site, device)
	}
	if site, device := as(l, "laptop"); site != "" || !device {
		t.Fatalf("a device's enrolment is recorded as (%q, device %v)", site, device)
	}
	// A name nothing enrolled against, a seeded one and a declared service are neither.
	if _, err := l.Enroll("added-by-hand", "org", "", "t1"); err != nil {
		t.Fatal(err)
	}
	if site, device := as(l, "added-by-hand"); site != "" || device {
		t.Fatalf("a name nothing enrolled against is recorded as (%q, device %v)", site, device)
	}
	if e := (Entry{Identity: "seeded", Enabled: true, DeviceEnrolledAt: seededDeviceEnrolmentSentinel}); e.EnrolledAsDevice() || e.EnrolledAsConnectorOf() != "" {
		t.Fatal("an identity seeded from a static list is taken for one this deployment enrolled")
	}
	if e := (Entry{Identity: "gateway", Enabled: true, DeviceEnrolledAt: "t1", Kind: KindService}); e.EnrolledAsDevice() {
		t.Fatal("an identity an administrator declared a service is taken for a device")
	}

	// The authority's copy, from a report: one that names the Site, and one from an Edge of a release that wrote
	// only the note.
	cp := NewLedger()
	for id, made := range map[string]MadeUnder{"conn-1": {ConnectorSite: "honsha"}, "conn-old": {}} {
		registered, err := cp.Enroll(id, "org", "", "t0")
		if err != nil {
			t.Fatal(err)
		}
		grant := registered.ReenrolmentNonce
		made.Registration, made.Grant = registered.Registration, &grant
		if _, err := cp.RecordEnrolmentReportContext(context.Background(), id, "org", "", ConnectorEnrolmentNote("honsha"), "", "t1", made); err != nil {
			t.Fatal(err)
		}
		if site, device := as(cp, id); site != "honsha" || device {
			t.Fatalf("the report of %s recorded (%q, device %v)", id, site, device)
		}
	}
	sent := false
	for _, e := range cp.ForTheBundle() {
		if e.Identity == "conn-1" {
			sent = e.ConnectorSite == "honsha"
		}
	}
	if !sent {
		t.Fatal("an Edge is not sent what the Connector enrolled as")
	}
	for _, id := range []string{"conn-1", "conn-old"} {
		if _, _, err := cp.AllowReenrolment(id, "org", "t2"); err != nil {
			t.Fatal(err)
		}
		if e, _ := cp.EntryFor(id); e.ConnectorSite != "" || e.Note != "" {
			t.Fatalf("a permission to enrol again kept what the enrolment before was: %q %q", e.ConnectorSite, e.Note)
		}
	}
	authority := cp.List()

	// An Edge that enrolled the Connector under the permission before the authority heard of it keeps what it
	// recorded when the authority's copy arrives saying nothing of it.
	edge := NewLedger()
	if err := edge.MergeAuthoritative(authority, "t2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := edge.EnrollForTenantAs("conn-1", "org", "", ConnectorEnrolmentNote("honsha"), "t3", "", "", "honsha"); err != nil {
		t.Fatal(err)
	}
	if err := edge.MergeAuthoritative(authority, "t4"); err != nil {
		t.Fatal(err)
	}
	if site, _ := as(edge, "conn-1"); site != "honsha" {
		t.Fatalf("the Edge's own enrolment lost what enrolled to a copy that has not heard of it: %q", site)
	}
	// A device that enrols under a name a Connector held is a device.
	if _, _, err := edge.EnrollForTenantAs("conn-old", "org", "", "enrolled with a token", "t3", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if site, device := as(edge, "conn-old"); site != "" || !device {
		t.Fatalf("a device enrolled under a name a Connector held is recorded as (%q, device %v)", site, device)
	}
}

// A permission to enrol again is dated, and the date is what an Edge is sent: a certificate dated before it is of
// the enrolment the permission ended.
func TestAPermissionToEnrolAgainIsDated(t *testing.T) {
	l := NewLedger()
	if _, err := l.Enroll("laptop", "org", "", "2026-12-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.ReenrolmentAllowedAtOf("laptop"); ok {
		t.Fatal("a name never permitted to enrol again has a date of permission")
	}
	if _, _, err := l.AllowReenrolment("laptop", "org", "2026-12-30T01:02:03Z"); err != nil {
		t.Fatal(err)
	}
	at, ok := l.ReenrolmentAllowedAtOf("laptop")
	if !ok || at.UTC().Format("2006-01-02T15:04:05Z") != "2026-12-30T01:02:03Z" {
		t.Fatalf("the permission is dated %v (%v)", at, ok)
	}
	sent := ""
	for _, e := range l.ForTheBundle() {
		if e.Identity == "laptop" {
			sent = e.ReenrolmentAllowedAt
		}
	}
	if sent != "2026-12-30T01:02:03Z" {
		t.Fatalf("an Edge is sent %q", sent)
	}
	// The enrolment it permits, and what is done to the entry afterwards, keep the date.
	if _, _, err := l.EnrollForTenantAs("laptop", "org", "", "enrolled with a token", "2026-12-30T02:00:00Z", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if at, ok := l.ReenrolmentAllowedAtOf("laptop"); !ok || at.Hour() != 1 {
		t.Fatalf("the enrolment that followed changed the date of the permission: %v (%v)", at, ok)
	}
}
