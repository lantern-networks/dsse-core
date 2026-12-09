package main

import (
	"os"
	"path/filepath"
	"testing"
)

// ★★★ AN UPGRADE GAVE EVERY OTHER MACHINE AN UPDATE KEY OF ITS OWN (2026-12-08 lab, three Regions).
//
// `dsse-install -upgrade` was run on region-b, region-c and then region-a. Afterwards region-a pinned the
// deployment's update key, region-b pinned another and region-c a third, and each of region-b and region-c held
// a private update-signing key it had just minted. The Console then refused a release signed with the
// deployment's key while region-b led ("checked against pinned public key fc582288…"), and every -verify check
// still passed.
//
// The upgrade regenerates derived files through repairDerivedFiles, which mints the update key when this
// directory holds no private half. A machine the founding one carried holds the pin and, by design, never the
// private half — so on every such machine the "missing" key was minted and the carried pin overwritten. The key
// that authorises running code on devices was then on runtime nodes, which is the thing its design keeps out.
//
// The pin is the deployment's. A machine without the private half keeps the pin it was carried, and mints
// nothing.
func TestAnUpgradeOfACarriedMachineKeepsTheDeploymentsUpdatePin(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	pin := deploymentFileContents(t, dir, agentUpdateSigningPublicFile)
	if pin == "" {
		t.Fatal("the founding machine names no update key")
	}
	dest := filepath.Join(t.TempDir(), "region-b.tar.gz")
	if _, _, err := carryDeploymentFor(dir, dest, machineShape{holds: regionShapeStateBearingJoin}, "region-b", nil); err != nil {
		t.Fatalf("carry: %v", err)
	}
	machine := unpackCarry(t, dest)
	if got := deploymentFileContents(t, machine, agentUpdateSigningPublicFile); got != pin {
		t.Fatalf("the carried machine was not given the deployment's pin: %q", got)
	}
	if err := repairDerivedFiles(machine); err != nil {
		t.Fatalf("regenerate the carried machine's files as -upgrade does: %v", err)
	}
	if got := deploymentFileContents(t, machine, agentUpdateSigningPublicFile); got != pin {
		t.Errorf("upgrading a carried machine replaced the deployment's update pin (%.16s… -> %.16s…): its control "+
			"plane refuses every release signed with the deployment's key, and its Edge disagrees with the others",
			pin, got)
	}
	if _, err := os.Stat(filepath.Join(machine, authorityDirName, agentUpdateSigningKeyFile)); err == nil {
		t.Error("upgrading a carried machine minted an update-signing key on it — the key that authorises running " +
			"code on every device, on a runtime node")
	}
}

// ★ AND A CARRIED MACHINE THAT HAS NO PIN DOES NOT INVENT ONE. Minting there gives that machine a key no other
// machine and no device knows; the pin it lacks is the founding machine's to carry.
func TestAnUpgradeOfACarriedMachineWithoutAPinMintsNone(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "region-c.tar.gz")
	if _, _, err := carryDeploymentFor(dir, dest, machineShape{holds: regionShapeStateBearingJoin}, "region-c", nil); err != nil {
		t.Fatalf("carry: %v", err)
	}
	machine := unpackCarry(t, dest)
	if err := os.Remove(filepath.Join(machine, agentUpdateSigningPublicFile)); err != nil {
		t.Fatal(err)
	}
	if err := repairDerivedFiles(machine); err != nil {
		t.Fatalf("regenerate the carried machine's files as -upgrade does: %v", err)
	}
	if got := deploymentFileContents(t, machine, agentUpdateSigningPublicFile); got != "" {
		t.Errorf("a carried machine with no pin was given one of its own (%.16s…), which nothing else trusts", got)
	}
	if _, err := os.Stat(filepath.Join(machine, authorityDirName, agentUpdateSigningKeyFile)); err == nil {
		t.Error("a carried machine with no pin minted an update-signing key")
	}
}

// ★★★ AND THE SECOND UPGRADE, NOT ONLY THE FIRST (2026-12-08 evening lab, three Regions). After the fixed
// installer's -upgrade, region-b and region-c each had an empty authority/ — the same repair, a few steps after
// the key, lays out the directories on every machine. The fix had asked "is there an authority directory here?"
// to tell the founding machine from a carried one, so from the second upgrade on, every machine answered yes, and a
// carried machine without a pin would mint the key that authorises running code on every device.
func TestASecondUpgradeOfACarriedMachineWithoutAPinMintsNone(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "region-c.tar.gz")
	if _, _, err := carryDeploymentFor(dir, dest, machineShape{holds: regionShapeStateBearingJoin}, "region-c", nil); err != nil {
		t.Fatalf("carry: %v", err)
	}
	machine := unpackCarry(t, dest)
	if err := os.Remove(filepath.Join(machine, agentUpdateSigningPublicFile)); err != nil {
		t.Fatal(err)
	}
	for upgrade := 1; upgrade <= 2; upgrade++ {
		if err := repairDerivedFiles(machine); err != nil {
			t.Fatalf("upgrade %d: regenerate the carried machine's files as -upgrade does: %v", upgrade, err)
		}
		if got := deploymentFileContents(t, machine, agentUpdateSigningPublicFile); got != "" {
			t.Errorf("upgrade %d gave a carried machine with no pin one of its own (%.16s…), which nothing else trusts",
				upgrade, got)
		}
		if _, err := os.Stat(filepath.Join(machine, authorityDirName, agentUpdateSigningKeyFile)); err == nil {
			t.Fatalf("upgrade %d minted an update-signing key on a carried machine", upgrade)
		}
	}
	if info, err := os.Stat(filepath.Join(machine, authorityDirName)); err != nil || !info.IsDir() {
		t.Log("note: the repair no longer lays out authority/ on a carried machine; this test still guards the key")
	}
}

// ★★ AND THE FOUNDING MACHINE WHOSE KEY WAS MOVED INTO A TOKEN, as the closing note of an install asks. Its
// directory then holds the pin and no private half — the same shape as a carried machine — and an upgrade minted a
// new pair over the pin there too, orphaning every device installed from this deployment.
func TestAnUpgradeAfterTheKeyWasMovedIntoATokenKeepsThePin(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	pin := deploymentFileContents(t, dir, agentUpdateSigningPublicFile)
	if err := os.Remove(filepath.Join(dir, authorityDirName, agentUpdateSigningKeyFile)); err != nil {
		t.Fatal(err)
	}
	if err := repairDerivedFiles(dir); err != nil {
		t.Fatalf("regenerate as -upgrade does: %v", err)
	}
	if got := deploymentFileContents(t, dir, agentUpdateSigningPublicFile); got != pin {
		t.Errorf("an upgrade after the private half was moved into a token replaced the pin (%.16s… -> %.16s…)",
			pin, got)
	}
	if _, err := os.Stat(filepath.Join(dir, authorityDirName, agentUpdateSigningKeyFile)); err == nil {
		t.Error("an upgrade minted a new update-signing key on a deployment whose key is kept in a token")
	}
}
