//go:build windows

package main

import (
	"os"
	"regexp"
	"testing"
)

// The upgrade step that puts DsseUpdater's saved conditions back must also restart it. StartServices has
// already started the new process with the package's arguments, which name no update key, so a restore that
// only writes the service configuration leaves the running updater refusing every manifest until somebody
// restarts it by hand (measured 2026-12-08).
func TestAnUpgradeRestartsTheUpdaterItGaveItsKeysBack(t *testing.T) {
	b, err := os.ReadFile("reconcile_config_pin_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	branch := regexp.MustCompile(`(?s)if service == "DsseUpdater" \{.*?reconcileUpdaterInForce\(\).*?\} else if r, err := restoreMissingPinsInServiceArgs\(service, stored\)`)
	if !branch.MatchString(src) {
		t.Fatal("doReconcileConfigPin must put DsseUpdater's conditions in force through reconcileUpdaterInForce, " +
			"not restore them into the service configuration alone")
	}
	seq := regexp.MustCompile(`(?s)var reconcileUpdaterInForce = func\(\) \(\[\]string, error\) \{\s*return putUpdaterConditionsInForce\(&windowsUpdaterOps\{\}\)\s*\}`)
	if !seq.MatchString(src) {
		t.Fatal("reconcileUpdaterInForce must use the restore-and-restart sequence (putUpdaterConditionsInForce)")
	}
}

// What that sequence does when the restore changed something and the updater is running: it restarts it.
// putUpdaterConditionsInForce has its own tests; this pins the case the upgrade depends on.
func TestRestoredConditionsRestartARunningUpdater(t *testing.T) {
	ops := &upgradeUpdaterOps{changed: true, running: true}
	if _, err := putUpdaterConditionsInForce(ops); err != nil {
		t.Fatal(err)
	}
	if ops.stops != 1 || ops.starts != 1 {
		t.Fatalf("stops=%d starts=%d, want a restart", ops.stops, ops.starts)
	}
}

type upgradeUpdaterOps struct {
	marker        string
	changed       bool
	running       bool
	stops, starts int
}

func (o *upgradeUpdaterOps) ReadMarker() (string, error) { return o.marker, nil }
func (o *upgradeUpdaterOps) WriteMarker(s string) error  { o.marker = s; return nil }
func (o *upgradeUpdaterOps) ClearMarker() error          { o.marker = ""; return nil }
func (o *upgradeUpdaterOps) ApplyConditions() (bool, []string, error) {
	return o.changed, nil, nil
}
func (o *upgradeUpdaterOps) Running() (bool, error) { return o.running, nil }
func (o *upgradeUpdaterOps) Stop() error            { o.stops++; o.running = false; return nil }
func (o *upgradeUpdaterOps) Start() error           { o.starts++; o.running = true; return nil }
