package agentupdate

import (
	"strings"
	"testing"
	"time"
)

// The wave's start and the device's clock are read side by side, so they are in one time zone.
func TestTheWaveStartReadsInTheDevicesTimeZone(t *testing.T) {
	was := time.Local
	time.Local = time.FixedZone("JST", 9*3600)
	t.Cleanup(func() { time.Local = was })
	since, err := RolloutPlan{EligibleSince: "2026-12-29T18:00:00Z"}.EligibleSinceTime()
	if err != nil || since.Format(time.RFC3339) != "2026-12-30T03:00:00+09:00" {
		t.Fatalf("wave start %s (%v)", since, err)
	}
	d := EvaluateGate(MaintenanceWindow{}, DeviceConditions{LocalNow: time.Date(2026, 12, 30, 1, 0, 0, 0, time.Local), EligibleSince: since.UTC()})
	if d.Proceed || !strings.Contains(d.Detail, "starts 2026-12-30 03:00 (device-local 2026-12-30 01:00 JST); 2h0m0s remain") {
		t.Fatalf("%+v", d)
	}
}
