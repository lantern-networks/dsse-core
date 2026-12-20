//go:build windows

package updateplatform

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// The publisher is named and usable, and the stored 0.5.1 MSI was signed with the certificate the organisation has
// since renewed: the device now pins the new one. --status, a dry run and a real rollback refuse it for the same
// reason, before the version being left is refused, before steering is taken down and before anything launches.
// When the stored package does satisfy the requirement, it is checked again immediately before the launch and
// launched once.
func TestAStoredPackageTheDeviceWouldRefuseIsNeverOffered(t *testing.T) {
	now := time.Now().UTC()
	oldCert, newCert := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	store, held := storedPackage(t, "0.5.1", "")
	asked := signedAs(t, lanternSig(oldCert))
	p := &rollbackCounter{Platform: &Platform{Store: store, FailOpen: true,
		Publisher: ParsePublisherRequirement("thumbprint:" + newCert)}}
	j := completedUpdateJournal(now)
	before := journalJSON(t, j)
	req := agentupdate.RollbackRequest{LeavingVersion: "0.5.2"}
	cfg := agentupdate.Config{Platform: agentupdate.PlatformWindows, Arch: agentupdate.ArchAMD64}
	saves := 0
	save := func(*agentupdate.Journal) error { saves++; return nil }

	_, serr := p.RestoreMaterialFor("0.5.1")
	if serr == nil || !strings.Contains(serr.Error(), oldCert) {
		t.Fatalf("--status would offer a package signed by a certificate this device no longer accepts: %v", serr)
	}
	want := serr.Error()
	dryCfg := cfg
	dryCfg.DryRun = true
	for name, c := range map[string]agentupdate.Config{"dry run": dryCfg, "real run": cfg} {
		out, err := agentupdate.Rollback(j, req, c, p, save, now)
		if err != nil || out.Action != agentupdate.ActionRefused || !strings.Contains(out.Reason, want) {
			t.Fatalf("%s = %s %q (%v), want the refusal --status gives (%q)", name, out.Action, out.Reason, err, want)
		}
	}
	if p.launches != 0 || p.disarms != 0 || p.rearms != 0 {
		t.Fatalf("launches=%d disarms=%d rearms=%d, want none", p.launches, p.disarms, p.rearms)
	}
	if after := journalJSON(t, j); after != before || saves != 0 {
		t.Fatalf("the journal changed (saves=%d):\nbefore %s\nafter  %s", saves, before, after)
	}

	// The package re-signed with the pinned certificate: offered, checked again at the launch, launched once.
	if *asked == 0 {
		t.Fatal("the refusals above were not reached through the signature check")
	}
	asked = signedAs(t, lanternSig(newCert))
	if got, err := p.RestoreMaterialFor("0.5.1"); err != nil || got != held {
		t.Fatalf("a package that satisfies the requirement: %q %v, want %q", got, err, held)
	}
	if note, err := VerifyPublisher(held, p.Publisher); err != nil || !strings.HasPrefix(note, "publisher verified") {
		t.Fatalf("the publisher check did not pass: %q %v", note, err)
	}
	*asked = 0
	out, err := agentupdate.Rollback(j, req, cfg, p, save, now)
	if err != nil || p.launches != 1 {
		t.Fatalf("rollback = %s %q %v (launches=%d), want one launch", out.Action, out.Reason, err, p.launches)
	}
	if *asked != 2 {
		t.Fatalf("the signature was checked %d time(s), want 2: before anything is recorded and again at the launch", *asked)
	}
}

// The real ExecuteRollback asks the shared judgement before it places the hold or finds msiexec.
func TestTheRealLaunchChecksThePackageFirst(t *testing.T) {
	b, err := os.ReadFile("platform_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)\nfunc \(p \*Platform\) ExecuteRollback\(.*?\n\}\n`).Find(b)
	if body == nil {
		t.Fatal("ExecuteRollback not found")
	}
	check := strings.Index(string(body), "p.checkRestorePackage(pkg, toVersion)")
	exe := strings.Index(string(body), `systemBinary("msiexec.exe")`)
	hold := strings.Index(string(body), "p.holdBeforeInstaller()")
	if check < 0 || exe < 0 || hold < 0 || check > exe || check > hold {
		t.Fatalf("ExecuteRollback does not check the stored package before msiexec and the hold (check=%d msiexec=%d hold=%d)",
			check, exe, hold)
	}
	restore := regexp.MustCompile(`(?s)\nfunc \(p \*Platform\) RestoreMaterialFor\(.*?\n\}\n`).Find(b)
	if !strings.Contains(string(restore), "p.checkRestorePackage(pkg, version)") {
		t.Fatal("RestoreMaterialFor does not ask the same judgement before the rollback records anything")
	}
}

// The same, against a real signed release MSI and the real Authenticode check: DSSE_TEST_SIGNED_MSI names one, and
// DSSE_TEST_SIGNED_MSI_ORG the Subject O= it was signed by. Skipped when not given.
func TestLiveAStoredReleaseSignedByAnotherCertificateIsNeverOffered(t *testing.T) {
	msi, org := os.Getenv("DSSE_TEST_SIGNED_MSI"), os.Getenv("DSSE_TEST_SIGNED_MSI_ORG")
	if msi == "" || org == "" {
		t.Skip("DSSE_TEST_SIGNED_MSI and DSSE_TEST_SIGNED_MSI_ORG name no signed release MSI")
	}
	now := time.Now().UTC()
	store, held := storedPackage(t, "0.5.1", msi)
	p := &rollbackCounter{Platform: &Platform{Store: store, FailOpen: true,
		Publisher: ParsePublisherRequirement("thumbprint:" + strings.Repeat("cd", 32))}}
	j := completedUpdateJournal(now)
	before := journalJSON(t, j)
	req := agentupdate.RollbackRequest{LeavingVersion: "0.5.2"}
	cfg := agentupdate.Config{Platform: agentupdate.PlatformWindows, Arch: agentupdate.ArchAMD64}
	_, serr := p.RestoreMaterialFor("0.5.1")
	if serr == nil || !strings.Contains(serr.Error(), "this device pins") {
		t.Fatalf("a release signed by another certificate was offered: %v", serr)
	}
	out, err := agentupdate.Rollback(j, req, cfg, p, func(*agentupdate.Journal) error { return nil }, now)
	if err != nil || out.Action != agentupdate.ActionRefused || !strings.Contains(out.Reason, serr.Error()) ||
		p.launches+p.disarms+p.rearms != 0 || journalJSON(t, j) != before {
		t.Fatalf("real run = %s %q %v (launches=%d disarms=%d), journal changed=%t", out.Action, out.Reason, err,
			p.launches, p.disarms, journalJSON(t, j) != before)
	}

	p.Publisher = ParsePublisherRequirement("subject:" + org)
	if got, err := p.RestoreMaterialFor("0.5.1"); err != nil || got != held {
		t.Fatalf("the release signed by %s: %q %v", org, got, err)
	}
	if note, err := VerifyPublisher(held, p.Publisher); err != nil || !strings.HasPrefix(note, "publisher verified") {
		t.Fatalf("the real publisher check did not pass: %q %v", note, err)
	}
	if out, err := agentupdate.Rollback(j, req, cfg, p, func(*agentupdate.Journal) error { return nil }, now); err != nil || p.launches != 1 {
		t.Fatalf("rollback = %s %q %v (launches=%d), want one launch", out.Action, out.Reason, err, p.launches)
	}
}
