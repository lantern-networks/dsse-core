package revocation

import (
	"context"
	"testing"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// The Console marks the enrolled name (lower case); the flow carries the name in the certificate.
func TestARiskSetInTheConsoleAppliesToADeviceNamedInCapitals(t *testing.T) {
	o := NewHighRiskOverlay()
	if _, err := o.SetDeviceRiskContext(context.Background(), "pc-053-a", "critical"); err != nil {
		t.Fatal(err)
	}
	if severity, ok := o.IsHighRisk("PC-053-A"); !ok || severity != "critical" {
		t.Fatalf("not applied: %q %v", severity, ok)
	}
	if _, ok := o.IsHighRisk("PC-053-B"); ok {
		t.Fatal("applied to another device")
	}
	if _, err := o.RaiseDeviceRisk("PC-053-A", "high"); err != nil {
		t.Fatal(err)
	}
	if marks := o.Snapshot(); len(marks) != 1 || marks["pc-053-a"] != "critical" {
		t.Fatalf("one device, two marks: %v", marks)
	}
	if _, err := o.SetDeviceRiskContext(context.Background(), "pc-053-a", "none"); err != nil {
		t.Fatal(err)
	}
	if _, ok := o.IsHighRisk("PC-053-A"); ok || len(o.Snapshot()) != 0 {
		t.Fatal("Normal did not clear the device")
	}
}

// What an earlier version saved under both spellings is one device after the upgrade, at the higher severity.
func TestSavedMarksThatDifferInCaseBecomeOne(t *testing.T) {
	p := &admissionRestorePersister{data: []byte(`{"schema_version":"high_risk_overlay_state.v2","devices":{"PC-1":"high","pc-1":"medium","pc-2":"medium"},"users":{},"legacy_unattributed":{"Kim":"high"}}`)}
	o := NewHighRiskOverlay()
	if err := o.SetPersister(blobstore.Persister(p)); err != nil {
		t.Fatal(err)
	}
	if severity, _ := o.IsHighRisk("Pc-1"); severity != "high" {
		t.Fatalf("got %q", severity)
	}
	if severity, _ := o.IsHighRisk("PC-2"); severity != "medium" {
		t.Fatalf("got %q", severity)
	}
	// An id nobody could attribute is still matched only as it was written, and can be resolved by that spelling.
	if _, ok := o.IsHighRisk("Kim"); !ok {
		t.Fatal("unattributed mark lost")
	}
	if _, ok := o.IsHighRisk("kim"); ok {
		t.Fatal("unattributed mark widened")
	}
	if _, err := o.DiscardLegacyUnattributed("Kim", "high"); err != nil {
		t.Fatal(err)
	}
	if _, err := o.SetDeviceRisk("pc-1", "none"); err != nil {
		t.Fatal(err)
	}
	if _, ok := o.IsHighRisk("PC-1"); ok {
		t.Fatal("cleared mark returned under the other spelling")
	}
}

func TestAPulledSetMatchesByEnrolledName(t *testing.T) {
	o := NewHighRiskOverlay()
	o.ReplaceSyncedKeeping(map[string]string{"PC-1": "medium", "pc-1": "critical"}, map[string]string{"Pc-2": "high"})
	for name, want := range map[string]string{"PC-1": "critical", "pc-2": "high"} {
		if got, _ := o.IsHighRisk(name); got != want {
			t.Fatalf("%s: %q, want %q", name, got, want)
		}
	}
}
