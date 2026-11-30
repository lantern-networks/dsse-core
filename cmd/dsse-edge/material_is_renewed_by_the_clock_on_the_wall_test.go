package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// ★★★ 2026-11-27: with the machines' clocks moved forward under running Edges, an organization's material ended and
// was not asked for again — "two thirds of its life" was measured by how long the process had run, which a clock
// that is set does not move. The rule is kept by the clock on the wall, the one a certificate ends by.
func TestMaterialIsRenewedByTheClockOnTheWall(t *testing.T) {
	// What is recorded at install carries no reading of the process's own clock, so nothing compared with it can be
	// compared by that clock.
	if at := materialInstalledNow(); strings.Contains(at.String(), " m=") {
		t.Fatalf("the time of install carries the process's own clock: %s", at)
	}
	// Installed nine hours ago for twelve: due, asked with a reading that does carry the process's clock.
	f := &tenantTransportMaterialFetcher{}
	f.installedAt = time.Now().Add(-9 * time.Hour).Round(0)
	f.expiry = f.installedAt.Add(12 * time.Hour)
	if !f.renewalDue(time.Now()) {
		t.Fatal("material nine hours into twelve is not asked for outright")
	}
	f.installedAt = time.Now().Add(-time.Hour).Round(0)
	f.expiry = f.installedAt.Add(12 * time.Hour)
	if f.renewalDue(time.Now()) {
		t.Fatal("material one hour into twelve is asked for outright on every poll")
	}
	// Ended on the wall: due, whatever the process's clock says.
	f.installedAt = time.Now().Add(-13 * time.Hour).Round(0)
	f.expiry = f.installedAt.Add(12 * time.Hour)
	if !f.renewalDue(time.Now()) {
		t.Fatal("material that has ended is not asked for outright")
	}
	// The call sites, not only the helper: the install records the wall's time, and the rule reads the wall's.
	raw, err := os.ReadFile("tenant_transport_material_fetch.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if strings.Count(src, "f.installedAt = ") != 1 || !strings.Contains(src, "f.installedAt = materialInstalledNow()") {
		t.Fatal("the install does not record its time by the clock on the wall")
	}
	rule := src[strings.Index(src, "func (f *tenantTransportMaterialFetcher) renewalDue("):]
	rule = rule[:strings.Index(rule, "\n}\n")]
	strip, compare := strings.Index(rule, "now = now.Round(0)"), strings.Index(rule, "now.After(")
	if strip < 0 || compare < 0 || strip > compare {
		t.Fatal("the rule compares before it has set the process's own clock aside")
	}
}
