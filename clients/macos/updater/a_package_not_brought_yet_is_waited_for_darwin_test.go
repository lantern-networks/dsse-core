//go:build darwin

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/clients/macos/updateplatform"
)

// ★ A WAIT FOR THE PACKAGE IS NOT A REFUSAL (0.5.2, H3; 2026-12-09 lab). The agent brings a release package
// right after the manifest; a pass in between found it missing, fetched the Edge's route itself (refused, always)
// and reported "could not stage" to the Console, where it stood until the install.
//
// The rig publishes 0.5.4 to a Mac running 0.5.3, from the Edge's route, with nothing staged yet.
func notBroughtRig(t *testing.T) (*updater, []byte, string) {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(updateplatform.SetDataRootForTest(dir))
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := agentpolicy.NewSignerFromCrypto(priv)
	if err != nil {
		t.Fatal(err)
	}
	const offered = "0.5.4"
	pkg := []byte("the package")
	sum := sha256.Sum256(pkg)
	now := time.Now().UTC()
	m := agentupdate.Manifest{
		Schema: agentupdate.SchemaVersion, Version: offered, Platform: agentupdate.PlatformDarwin,
		Arch: updateplatform.CurrentArch(), Channel: "stable", Delivery: agentupdate.DeliveryDSSE,
		ArtifactKind: agentupdate.ArtifactKindPKG,
		// A port nothing listens on: if the updater fetched this itself, the reason would say so.
		ArtifactURL:    "https://127.0.0.1:9/steer/agent-update-artifact?platform=darwin&arch=arm64",
		ArtifactSHA256: hex.EncodeToString(sum[:]), ArtifactSize: int64(len(pkg)),
		ReleasedAt: now.Add(-time.Hour).Format(time.RFC3339),
		NotAfter:   now.Add(720 * time.Hour).Format(time.RFC3339),
	}
	env, err := agentupdate.Sign(signer, m, now)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(env)
	manifestPath := filepath.Join(dir, "update-manifest.json")
	if err := os.WriteFile(manifestPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(dir, "update", "journal.json")
	if err := os.MkdirAll(filepath.Dir(journalPath), 0o700); err != nil {
		t.Fatal(err)
	}
	return &updater{
		manifestPath: manifestPath,
		planPath:     filepath.Join(dir, "update-plan.json"),
		journalPath:  journalPath,
		updateKeys:   []string{signer.PublicKeyHex()},
		platform:     dryRunPlatform{running: "0.5.3"},
	}, pkg, offered
}

// bring puts the package where the agent puts it.
func bring(t *testing.T, version string, pkg []byte) {
	t.Helper()
	staged, err := updateplatform.StagedPath(version)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(staged), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, pkg, 0o600); err != nil {
		t.Fatal(err)
	}
}

func clearedReports(t *testing.T, u *updater) int {
	t.Helper()
	entries, _ := os.ReadDir(agentupdate.ReportsDir(u.journalPath))
	n := 0
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(agentupdate.ReportsDir(u.journalPath), e.Name()))
		if err == nil && strings.Contains(string(b), `"refusal_cleared":true`) {
			n++
		}
	}
	return n
}

func TestAPackageNotBroughtYetIsWaitedForAndNotReported(t *testing.T) {
	u, _, offered := notBroughtRig(t)
	t0 := time.Now()
	res := u.pass(t0)
	if res.action != actionWaitingForPackage {
		t.Fatalf("a package the agent has not brought was not waited for: %+v", res)
	}
	if strings.Contains(res.reason, "127.0.0.1") || strings.Contains(res.reason, "HTTP") {
		t.Fatalf("the updater fetched the Edge's route itself: %q", res.reason)
	}
	if got := nextPassAfter(res, 30*time.Minute); got != inProgressRecheck {
		t.Fatalf("a wait for the package is looked at again after %s, not within a minute", got)
	}
	u.pass(t0.Add(packageWaitBeforeReport - time.Minute))
	if got := refusalsQueued(t, u); len(got) != 0 {
		t.Fatalf("a wait shorter than %s was reported to the Console: %v", packageWaitBeforeReport, got)
	}
	j, err := agentupdate.LoadJournal(u.journalPath)
	if err == nil && (j.TargetVersion == offered || j.Failures[offered] > 0) {
		t.Fatalf("a wait for the package was taken for an attempt: %+v", j)
	}
}

func TestAWaitThatLastsIsReportedAndItsArrivalClearsIt(t *testing.T) {
	u, pkg, offered := notBroughtRig(t)
	t0 := time.Now()
	u.pass(t0)
	u.pass(t0.Add(packageWaitBeforeReport + time.Minute))
	got := refusalsQueued(t, u)
	if len(got) != 1 || !strings.Contains(got[0], offered) || !strings.Contains(got[0], "has not brought") {
		t.Fatalf("a wait that outlasted %s did not reach the Console once: %v", packageWaitBeforeReport, got)
	}
	u.pass(t0.Add(packageWaitBeforeReport + 2*time.Minute))
	if again := refusalsQueued(t, u); len(again) != 1 {
		t.Fatalf("the same wait was reported again (%d)", len(again))
	}
	bring(t, offered, pkg)
	res := u.pass(t0.Add(packageWaitBeforeReport + 3*time.Minute))
	if res.action == actionWaitingForPackage {
		t.Fatalf("a package that arrived is still waited for: %+v", res)
	}
	if n := clearedReports(t, u); n != 1 {
		t.Fatalf("the Console was not told once that the wait is over (%d)", n)
	}
}

func TestARehearsalReportsNoWait(t *testing.T) {
	u, _, _ := notBroughtRig(t)
	u.dryRun = true
	t0 := time.Now()
	u.pass(t0)
	u.pass(t0.Add(packageWaitBeforeReport + time.Minute))
	if got := refusalsQueued(t, u); len(got) != 0 {
		t.Fatalf("a dry run queued %d report(s) of a wait", len(got))
	}
}

// The arrival clears only the wait it reported: a poisoned version's standing refusal stays (the rig stages the
// package, so every pass reaches the arrival).
func TestAnArrivalLeavesAnotherRefusalStanding(t *testing.T) {
	u, _ := poisonedRig(t)
	u.pass(time.Now())
	u.pass(time.Now().Add(time.Minute))
	if n := clearedReports(t, u); n != 0 {
		t.Fatalf("a package on disk cleared a refusal that was not about waiting for it (%d)", n)
	}
}
