package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ★★★ THE RE-JOIN THE PLAN PRINTS IS -start-node (fifteenth review, R14-7). The order a plan prints for a machine
// joining again unpacks a carry over its old directory and runs -start-node. The check for a private update-signing
// key that is not the deployment's ran in the repair and in -region, and not there — so the machine the 2026-12-08
// build gave a key of its own started with that key on it. Every way a machine is started is refused while it
// holds one, and the file is named and left where it is.
func TestStartNodeRefusesAMachineHoldingAnotherUpdateKey(t *testing.T) {
	p := threeNodesOneRegionPlan()
	dir := installerFixture(t, p)
	seed, _ := anotherUpdateKey(t)
	stray := filepath.Join(dir, agentUpdateSigningKeyFile)
	if err := os.WriteFile(stray, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	starts := 0
	start := func(context.Context, string, string) error { starts++; return nil }
	ready := func(context.Context, *Plan, string, string) (installPreflightResult, error) {
		return installPreflightResult{Ready: true}, nil
	}
	r, err := startLocalNode(context.Background(), p, dir, "node-a", "", "", "", ready, start)
	if err == nil || r.Started || starts != 0 {
		t.Fatalf("a machine holding another update key was started (started=%v, err=%v)", r.Started, err)
	}
	if !strings.Contains(err.Error(), stray) {
		t.Errorf("the refusal does not name the key: %v", err)
	}
	if _, serr := os.Stat(stray); serr != nil {
		t.Errorf("the key was removed: %v", serr)
	}
}

// And the preflight an operator runs before -start-node reports it, so the refusal is not first met at start.
func TestThePreflightReportsAnotherUpdateKey(t *testing.T) {
	p := threeNodesOneRegionPlan()
	p.DataLayer = candidateDataLayer()
	dir := installerFixtureWithArchive(t, p, false)
	deps := preflightFixtureDeps(t, dir, p)
	if result, err := installPreflight(context.Background(), p, dir, "", deps); err != nil || !result.Ready {
		t.Fatalf("the fixture does not pass preflight on its own: %+v %v", result, err)
	}
	seed, _ := anotherUpdateKey(t)
	stray := filepath.Join(dir, agentUpdateSigningKeyFile)
	if err := os.WriteFile(stray, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	result, _ := installPreflight(context.Background(), p, dir, "", deps)
	if result.Ready {
		t.Fatal("the preflight passed a machine holding another update key")
	}
	named := false
	for _, c := range result.Checks {
		if !c.OK && strings.Contains(c.Detail, stray) {
			named = true
		}
	}
	if !named {
		t.Fatalf("no failed check names the key: %+v", result.Checks)
	}
}

// ★★ A PLACE THAT COULD NOT BE READ IS NOT A PLACE WITH NO KEY (fifteenth review, R14-7). The query treated a
// permission error as "absent", so a key behind a directory the installer could not enter passed every check.
// Not knowing is said, and refused: by the start, by the repair, and by -verify, which fails rather than passes.
func TestAnUpdateKeyPlaceThatCannotBeReadIsNotAbsent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory whatever its mode")
	}
	p := threeNodesOneRegionPlan()
	dir := installerFixture(t, p)
	authority := filepath.Join(dir, authorityDirName)
	if err := os.Chmod(authority, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(authority, 0o700) })

	stray, unchecked := updateSigningKeyFindings(dir)
	if len(stray) != 0 || len(unchecked) == 0 {
		t.Fatalf("an unreadable place was not reported as unchecked: stray=%v unchecked=%v", stray, unchecked)
	}
	if r := verifyNoStrayUpdateSigningKey(dir); len(r) != 1 || r[0].ok || !strings.Contains(r[0].note, "could not") {
		t.Fatalf("-verify passed a machine whose update key places could not be read: %+v", r)
	}
	if err := updateSigningKeyRepairBlocker(dir); err == nil || !strings.Contains(err.Error(), "could not") {
		t.Fatalf("the repair went ahead without being able to look: %v", err)
	}
	starts := 0
	start := func(context.Context, string, string) error { starts++; return nil }
	ready := func(context.Context, *Plan, string, string) (installPreflightResult, error) {
		return installPreflightResult{Ready: true}, nil
	}
	if r, err := startLocalNode(context.Background(), p, dir, "node-a", "", "", "", ready, start); err == nil || r.Started || starts != 0 {
		t.Fatalf("a machine whose update key places could not be read was started (err=%v)", err)
	}
}
