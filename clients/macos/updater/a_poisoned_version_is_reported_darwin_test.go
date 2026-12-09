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

// ★ A POISONED VERSION IS REFUSED ON EVERY PASS AND USED TO BE REPORTED ON NONE (2026-12-08, sa.lab051). On the
// Windows device the third failure poisoned 0.5.4; every pass after that refused it with no new terminal state,
// so the Console kept showing the 09:18 failure and nothing more, and the operator read "waiting" for an hour on
// a device that had stopped trying. This Mac's updater had the same shape.
//
// The rig offers a version this Mac has already poisoned, with its bytes staged so the pass reaches Run.
func poisonedRig(t *testing.T) (*updater, string) {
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
	bytes := []byte("the package")
	sum := sha256.Sum256(bytes)
	now := time.Now().UTC()
	m := agentupdate.Manifest{
		Schema: agentupdate.SchemaVersion, Version: offered, Platform: agentupdate.PlatformDarwin,
		Arch: updateplatform.CurrentArch(), Channel: "stable", Delivery: agentupdate.DeliveryDSSE,
		ArtifactKind: agentupdate.ArtifactKindPKG, ArtifactURL: "https://example.test/a.pkg",
		ArtifactSHA256: hex.EncodeToString(sum[:]), ArtifactSize: int64(len(bytes)),
		ReleasedAt: now.Add(-time.Hour).Format(time.RFC3339),
		NotAfter:   now.Add(720 * time.Hour).Format(time.RFC3339),
	}
	staged, err := updateplatform.StagedPath(offered)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(staged), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, bytes, 0o600); err != nil {
		t.Fatal(err)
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
	j := agentupdate.NewJournal()
	j.Begin(offered, "0.5.3", now.Add(-2*time.Hour))
	for i := 0; i < agentupdate.DefaultMaxAttempts; i++ {
		j.RecordFailure("the installer could not be launched", agentupdate.DefaultMaxAttempts, now.Add(-time.Hour))
	}
	// The failure was reported when it happened; what is left is the standing refusal.
	j.MarkOutcomeReported()
	if ok, _ := j.IsPoisoned(offered); !ok {
		t.Fatal("the rig did not poison the offered version")
	}
	if err := j.Save(journalPath); err != nil {
		t.Fatal(err)
	}
	return &updater{
		manifestPath: manifestPath,
		planPath:     filepath.Join(dir, "update-plan.json"),
		journalPath:  journalPath,
		updateKeys:   []string{signer.PublicKeyHex()},
		platform:     dryRunPlatform{running: "0.5.3"},
	}, offered
}

func refusalsQueued(t *testing.T, u *updater) []string {
	t.Helper()
	entries, _ := os.ReadDir(agentupdate.ReportsDir(u.journalPath))
	var out []string
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(agentupdate.ReportsDir(u.journalPath), e.Name()))
		if err != nil || !strings.Contains(string(b), agentupdate.ReportRefused) {
			continue
		}
		out = append(out, string(b))
	}
	return out
}

func TestAPoisonedVersionIsReportedOnceAsAStandingRefusal(t *testing.T) {
	u, offered := poisonedRig(t)
	res := u.pass(time.Now())
	if res.action != agentupdate.ActionRefused {
		t.Fatalf("a poisoned offered version was not refused: %+v", res)
	}
	got := refusalsQueued(t, u)
	if len(got) != 1 || !strings.Contains(got[0], offered) || !strings.Contains(got[0], "poisoned") {
		t.Fatalf("the refusal of a poisoned version did not reach the fleet view: %d queued %v", len(got), got)
	}
	u.pass(time.Now().Add(30 * time.Minute))
	if again := refusalsQueued(t, u); len(again) != 1 {
		t.Fatalf("the same refusal was queued again on the next pass (%d) — the fleet view fills with repetition", len(again))
	}
}

func TestARehearsalQueuesNoRefusalOfAPoisonedVersion(t *testing.T) {
	u, _ := poisonedRig(t)
	u.dryRun = true
	u.pass(time.Now())
	if got := refusalsQueued(t, u); len(got) != 0 {
		t.Fatalf("a dry run queued %d refusal(s)", len(got))
	}
}

// addressedPlatform is the rig's platform with a name, the way the real one reads it from the extension's marker.
type addressedPlatform struct{ dryRunPlatform }

func (addressedPlatform) Addressing() (string, string) { return "laptop-1", "acme" }

// ★ THE ADMINISTRATOR'S RETRY REACHES Run FROM THE PLAN THIS MAC READ (2026-12-08). Asserted on the journal ON
// DISK after a whole pass, not on agentupdate.Run: the pass is where the plan's retry has to be handed on, and a
// pass that forgot it would leave the version poisoned however right Run is.
func TestAPassActsOnTheRetryInThePlanThisMacRead(t *testing.T) {
	u, offered := poisonedRig(t)
	u.platform = addressedPlatform{dryRunPlatform{running: "0.5.3"}}
	now := time.Now().UTC()
	plan := agentupdate.RolloutPlan{SchemaVersion: agentupdate.RolloutPlanSchema, DeviceIdentity: "laptop-1",
		TenantID: "acme", TargetVersion: offered, GeneratedAt: now.Add(-time.Minute).Format(time.RFC3339),
		Retry: &agentupdate.PlanRetry{Version: offered, RequestedAt: now.Add(-2 * time.Minute).Format(time.RFC3339)}}
	body, _ := json.Marshal(plan)
	if err := os.WriteFile(u.planPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	u.pass(now)
	j, err := agentupdate.LoadJournal(u.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if poisoned, _ := j.IsPoisoned(offered); poisoned {
		t.Fatal("the pass did not hand the plan's retry to Run: the version is still poisoned")
	}
	if j.RetriesHonoured[offered] == "" {
		t.Fatalf("the honoured retry was not recorded on disk: %+v", j.RetriesHonoured)
	}
}
