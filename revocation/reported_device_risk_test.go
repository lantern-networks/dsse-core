package revocation

import (
	"context"
	"testing"
)

// On a shared store a reported risk is saved before it is published, and never lowers what another writer saved.
func TestAReportedRiskIsSavedBeforeItIsPublished(t *testing.T) {
	store := &failingContextPersister{raw: []byte(`{"schema_version":"high_risk_overlay_state.v2","devices":{"b":"critical"}}`)}
	o := NewHighRiskOverlay()
	if err := o.SetPersister(store); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := o.AcceptReportedDeviceRisk(context.Background(), "a", "high"); err == nil || changed {
		t.Fatalf("an unsaved report was accepted: changed=%v err=%v", changed, err)
	}
	if severity, _ := o.IsHighRisk("a"); severity != "" {
		t.Fatalf("an unsaved report was published as %q", severity)
	}
	shared := &automaticSharedStore{}
	if err := shared.Save(store.raw); err != nil {
		t.Fatal(err)
	}
	o = NewHighRiskOverlay()
	if err := o.SetPersister(shared); err != nil {
		t.Fatal(err)
	}
	if held, changed, err := o.AcceptReportedDeviceRisk(context.Background(), "b", "high"); err != nil || changed || held != "critical" {
		t.Fatalf("held=%q changed=%v err=%v", held, changed, err)
	}
	if held, changed, err := o.AcceptReportedDeviceRisk(context.Background(), " a ", "High"); err != nil || !changed || held != "high" {
		t.Fatalf("held=%q changed=%v err=%v", held, changed, err)
	}
}
