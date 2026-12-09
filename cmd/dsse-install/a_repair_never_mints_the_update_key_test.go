package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ★★★ A REPAIR IS NOT AN INSTALL (fourteenth review, R14-6). The founding machine whose update key was moved into a
// token, as the closing note of an install asks, holds the pin and no private half. If the pin is then lost too —
// a backup taken without it and restored, a file removed by hand — the repair that -upgrade runs used to mint a
// new pair: the founding machine holds the deployment's other authorities, so it "was the one that mints". Every
// device installed from this deployment pins the old key, every new kit would carry the new one, and a key the
// operator had deliberately kept off disk was written back onto it.
//
// So a repair never mints. It derives a missing pin from the private half it holds, and with neither half it stops
// and says what to put back.
func TestARepairOfTheFoundingMachineWithNeitherUpdateHalfStopsAndMintsNothing(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	priv := filepath.Join(dir, authorityDirName, agentUpdateSigningKeyFile)
	pub := filepath.Join(dir, agentUpdateSigningPublicFile)
	for _, p := range []string{priv, pub} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	err := repairDerivedFiles(dir)
	if err == nil {
		t.Fatal("a repair of the founding machine with neither half of the update key went ahead")
	}
	if !strings.Contains(err.Error(), agentUpdateSigningPublicFile) {
		t.Errorf("the refusal does not name the file to put back: %v", err)
	}
	for _, p := range []string{priv, pub} {
		if _, serr := os.Stat(p); serr == nil {
			t.Errorf("the refused repair wrote %s — a key no device trusts", filepath.Base(p))
		}
	}
}

// And where the private half IS here, the pin is its public half — derived, not minted, and the same as before.
func TestARepairDerivesAMissingPinFromTheKeyThisMachineHolds(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	pin := deploymentFileContents(t, dir, agentUpdateSigningPublicFile)
	key := deploymentFileContents(t, filepath.Join(dir, authorityDirName), agentUpdateSigningKeyFile)
	if err := os.Remove(filepath.Join(dir, agentUpdateSigningPublicFile)); err != nil {
		t.Fatal(err)
	}
	if err := repairDerivedFiles(dir); err != nil {
		t.Fatalf("repair: %v", err)
	}
	if got := deploymentFileContents(t, dir, agentUpdateSigningPublicFile); got != pin {
		t.Errorf("the pin was not derived from the key here (%.16s… -> %.16s…)", pin, got)
	}
	if got := deploymentFileContents(t, filepath.Join(dir, authorityDirName), agentUpdateSigningKeyFile); got != key {
		t.Error("the repair replaced the private half of the update key")
	}
}

// A backup without the pin restores a deployment whose devices cannot be shown what to trust, and the repair
// above would then have nothing to derive it from on a machine whose key is in a token.
func TestABackupRefusesADeploymentWithoutItsUpdatePin(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, agentUpdateSigningPublicFile)); err != nil {
		t.Fatal(err)
	}
	files, _, err := deploymentFilesForBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []bool{false, true} {
		missing := missingDeploymentFiles(files, token)
		found := false
		for _, m := range missing {
			found = found || m == agentUpdateSigningPublicFile
		}
		if !found {
			t.Errorf("token=%v: a backup without %s is accepted (missing: %v)", token, agentUpdateSigningPublicFile, missing)
		}
	}
}

func anotherUpdateKey(t *testing.T) (seedHex, pubHex string) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(seed), hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

func carriedMachine(t *testing.T) (founding, machine string) {
	t.Helper()
	founding = t.TempDir()
	if err := run(founding, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "region-b.tar.gz")
	if _, _, err := carryDeploymentFor(founding, dest, machineShape{holds: regionShapeStateBearingJoin}, "region-b", nil); err != nil {
		t.Fatalf("carry: %v", err)
	}
	return founding, unpackCarry(t, dest)
}

func leaveAnUpdateKeyOn(t *testing.T, machine, seedHex string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(machine, authorityDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(machine, authorityDirName, agentUpdateSigningKeyFile)
	if err := os.WriteFile(p, []byte(seedHex), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// ★★★ THE KEY AN EARLIER UPGRADE LEFT BEHIND (fourteenth review, R14-7; the 2026-12-08 lab). A carried machine
// that an earlier build gave an update key of its own, carried again: it is handed the deployment's pin, the old
// private half stays where it was, both files are present, and every check passed. A device installed from a kit
// that trusted the old public half can be told to run code that key signs, from an operating node. Nothing deletes
// a private key on an operator's machine without them; the repair stops and names it.
func TestARepairOfACarriedMachineHoldingAnotherUpdateKeyStopsAndNamesIt(t *testing.T) {
	_, machine := carriedMachine(t)
	pin := deploymentFileContents(t, machine, agentUpdateSigningPublicFile)
	seed, _ := anotherUpdateKey(t)
	stray := leaveAnUpdateKeyOn(t, machine, seed)
	err := repairDerivedFiles(machine)
	if err == nil {
		t.Fatal("a carried machine holding an update key that is not the deployment's was repaired without a word")
	}
	if !strings.Contains(err.Error(), stray) {
		t.Errorf("the refusal does not name the key to take off this machine: %v", err)
	}
	if _, serr := os.Stat(stray); serr != nil {
		t.Error("the repair deleted a private key on the operator's machine")
	}
	if got := deploymentFileContents(t, machine, agentUpdateSigningPublicFile); got != pin {
		t.Error("the repair changed the deployment's pin on the carried machine")
	}
	r := verifyNoStrayUpdateSigningKey(machine)
	if len(r) != 1 || r[0].ok || !strings.Contains(r[0].note, stray) {
		t.Fatalf("-verify on this machine does not fail on the key: %+v", r)
	}
}

// And a carried machine with no pin at all but a private update key: whatever key it is, it is not one this
// machine is the place for.
func TestACarriedMachineWithAnUpdateKeyAndNoPinIsRefused(t *testing.T) {
	_, machine := carriedMachine(t)
	if err := os.Remove(filepath.Join(machine, agentUpdateSigningPublicFile)); err != nil {
		t.Fatal(err)
	}
	seed, _ := anotherUpdateKey(t)
	stray := leaveAnUpdateKeyOn(t, machine, seed)
	err := repairDerivedFiles(machine)
	if err == nil || !strings.Contains(err.Error(), stray) {
		t.Fatalf("a carried machine holding an update key and no pin was repaired: %v", err)
	}
	// Said as what it is: no pin here to compare with, rather than a comparison with an empty one.
	if !strings.Contains(err.Error(), "pinned nowhere on this machine") {
		t.Errorf("the refusal does not say this machine holds no pin: %v", err)
	}
	if got := deploymentFileContents(t, machine, agentUpdateSigningPublicFile); got != "" {
		t.Errorf("the carried machine was given a pin from the stray key (%.16s…)", got)
	}
}

// What is NOT refused: the founding machine's own key, and a machine holding no update key at all. -verify says
// on these that it checked this machine only — it cannot read the files of the others.
func TestTheDeploymentsOwnUpdateKeyAndNoKeyAreNotStray(t *testing.T) {
	founding, machine := carriedMachine(t)
	for name, d := range map[string]string{"the founding machine": founding, "a carried machine": machine} {
		if err := repairDerivedFiles(d); err != nil {
			t.Fatalf("%s: repair refused: %v", name, err)
		}
		r := verifyNoStrayUpdateSigningKey(d)
		if len(r) != 1 || !r[0].ok {
			t.Fatalf("%s: -verify failed: %+v", name, r)
		}
		if !strings.Contains(r[0].note, "this machine") {
			t.Errorf("%s: the note does not say only this machine was looked at: %s", name, r[0].note)
		}
	}
}

// And a region joining from a carry untarred over an old directory: the join is where a re-carried machine is
// first touched, so it refuses there too, before writing anything.
func TestARegionJoiningWithAnotherUpdateKeyLeftOnItIsRefused(t *testing.T) {
	_, machine := carriedMachine(t)
	seed, _ := anotherUpdateKey(t)
	stray := leaveAnUpdateKeyOn(t, machine, seed)
	env := deploymentFileContents(t, machine, "deployment.env")
	err := regionInstall(machine, "region-b", machineShape{holds: regionShapeEdgesOnly, edges: true})
	if err == nil || !strings.Contains(err.Error(), stray) {
		t.Fatalf("a region joined holding an update key that is not the deployment's: %v", err)
	}
	if _, serr := os.Stat(stray); serr != nil {
		t.Error("the join deleted a private key on the operator's machine")
	}
	if got := deploymentFileContents(t, machine, "deployment.env"); got != env {
		t.Error("the refused join changed deployment.env")
	}
}
