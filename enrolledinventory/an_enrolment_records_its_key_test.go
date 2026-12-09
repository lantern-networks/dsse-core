package enrolledinventory

import (
	"context"
	"strings"
	"testing"
)

// An enrolment records the key of the certificate it issued — locally and from a report — a permission to enrol
// again clears it for the enrolment it permits, and an Edge keeps its own while the authority has not heard of it.
func TestAnEnrolmentRecordsTheKeyOfItsCertificate(t *testing.T) {
	keyA, keyB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	l := NewLedger()
	if _, _, err := l.EnrollDeviceForTenantWithMachineAndKey("laptop", "org", "", "", "t1", "", strings.ToUpper(keyA)); err != nil {
		t.Fatal(err)
	}
	if got, ok := l.DeviceKeyOf("laptop"); !ok || got != keyA {
		t.Fatalf("the local enrolment recorded %q (%v)", got, ok)
	}
	if NormalizeDeviceKey("not-a-key") != "" || NormalizeDeviceKey(strings.Repeat("g", 64)) != "" {
		t.Fatal("something that is not a SHA-256 was kept as a key")
	}

	// The authority's copy, from a report (the control plane's side).
	cp := NewLedger()
	registered, err := cp.Enroll("laptop", "org", "", "t0") // the name, as the issuer's claim registers it
	if err != nil {
		t.Fatal(err)
	}
	grant := registered.ReenrolmentNonce
	if _, err := cp.RecordEnrolmentReportContext(context.Background(), "laptop", "org", "", "", "", "t1",
		MadeUnder{Registration: registered.Registration, Grant: &grant, DeviceKeySHA256: keyA}); err != nil {
		t.Fatal(err)
	}
	if got, _ := cp.DeviceKeyOf("laptop"); got != keyA {
		t.Fatalf("the report recorded %q", got)
	}
	if _, _, err := cp.AllowReenrolment("laptop", "org", "t2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := cp.DeviceKeyOf("laptop"); got != "" {
		t.Fatalf("a permission to enrol again kept the earlier device's key %q", got)
	}
	authority := cp.List()

	// An Edge that enrolled the device under the permission before the authority heard of it keeps its own key
	// when the authority's copy arrives saying nothing of it.
	edge := NewLedger()
	if err := edge.MergeAuthoritative(authority, "t2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := edge.EnrollDeviceForTenantWithMachineAndKey("laptop", "org", "", "", "t3", "", keyB); err != nil {
		t.Fatal(err)
	}
	if err := edge.MergeAuthoritative(authority, "t4"); err != nil {
		t.Fatal(err)
	}
	if got, _ := edge.DeviceKeyOf("laptop"); got != keyB {
		t.Fatalf("the Edge's own enrolment lost its key to a copy that has not heard of it: %q", got)
	}
}
