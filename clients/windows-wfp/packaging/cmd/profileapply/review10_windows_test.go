//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ★ R2 (tenth review): a keeper runs from its own copy of the release tool, so the tool can still be replaced
// while a keeper runs — the next version's installer replaces it every time. Shown with a real running copy and
// the replacement the installer does (a rename over the tool).
func TestTheReleaseToolCanBeReplacedWhileAKeeperRuns(t *testing.T) {
	dir := t.TempDir()
	saved := verifyHoldPlace
	verifyHoldPlace = func(string, string) error { return nil } // a temporary folder's ancestors are the user's
	defer func() { verifyHoldPlace = saved }()

	tool := filepath.Join(dir, "profileapply.exe")
	ping, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), `System32\PING.EXE`))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool, ping, 0o600); err != nil {
		t.Fatal(err)
	}
	keeper, err := keeperCopy(tool)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(keeper) != dir || !strings.HasPrefix(filepath.Base(keeper), "keeper-") || keeper == tool {
		t.Fatalf("the keeper runs from %s, not from its own copy beside the tool", keeper)
	}
	run := exec.Command(keeper, "-n", "6", "127.0.0.1")
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = run.Process.Kill(); _ = run.Wait() }()
	time.Sleep(300 * time.Millisecond)

	next := filepath.Join(dir, "profileapply-next.new")
	if err := os.WriteFile(next, ping, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, tool); err != nil {
		t.Fatalf("the tool could not be replaced while a keeper ran: %v", err)
	}
	// A second keeper's copy is a new file; the running one is not removed from under it.
	second, err := keeperCopy(tool)
	if err != nil {
		t.Fatal(err)
	}
	if second == keeper {
		t.Fatal("two keepers share one copy")
	}
	if _, err := os.Stat(keeper); err != nil {
		t.Fatal("a running keeper's copy was removed")
	}
}

// R2: the keeper that startKeeper starts is the copy, never the tool.
func TestStartKeeperRunsTheCopy(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nfunc startKeeper\(.*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if !regexp.MustCompile(`(?s)keeper, err := keeperCopy\(tool\).*?exec\.Command\(keeper, "--keep-hold-until-steering"`).Match(body) ||
		regexp.MustCompile(`exec\.Command\(tool,`).Match(body) {
		t.Error("the keeper is started from the release tool itself")
	}
}

// ★ R1: the Start menu item's cmd.exe runs with /d, so no AutoRun runs with the administrator's consent.
func TestTheReleaseShortcutSkipsAutoRun(t *testing.T) {
	if !regexp.MustCompile("`DSSE_ARGS=/d /c \"\"`").Match(src(t, "hold_recovery_windows.go")) {
		t.Error("the Start menu item's cmd.exe does not start with /d /c")
	}
}

// ★ R4: the recovery's small files are written to a fresh exclusive name, claimed, verified and renamed into a
// verified folder, and read only once verified; the decisions file likewise.
func TestTheRecoveryFilesAreWrittenAndReadOnlyWhereAnAdministratorsOwnershipIsShown(t *testing.T) {
	f := src(t, "hold_files_windows.go")
	w := regexp.MustCompile(`(?s)\nfunc writeHoldFile\(.*?\n\}\n`).Find(f)
	if !regexp.MustCompile(`(?s)verifyHoldPlace\(dir, ""\).*?os\.CreateTemp\(dir,.*?f\.Sync\(\).*?claimForAdministrators\(tmp\).*?verifyHoldPlace\(dir, tmp\).*?durablefile\.Replace\(tmp,`).Match(w) {
		t.Error("writeHoldFile does not verify, create exclusively, claim and verify before renaming")
	}
	r := regexp.MustCompile(`(?s)\nfunc readHoldFile\(.*?\n\}\n`).Find(f)
	if !regexp.MustCompile(`(?s)verifyHoldPlace\(dir, path\).*?os\.ReadFile\(path\)`).Match(r) {
		t.Error("readHoldFile reads before verifying")
	}
	a := regexp.MustCompile(`(?s)\nfunc appendHoldDecision\(.*?\n\}\n`).Find(f)
	if !regexp.MustCompile(`(?s)verifyHoldPlace\(dir, ""\).*?O_EXCL.*?verifyHoldPlace\(dir, path\).*?O_APPEND`).Match(a) {
		t.Error("the decisions file is appended to without the checks")
	}
	h := src(t, "hold_recovery_windows.go")
	for _, want := range []string{`writeHoldFile(servicesBeforeName, b)`, `readHoldFile(servicesBeforeName)`,
		`writeHoldFile(pinOwnerName,`, `failclosedhold.PinOwner()`, `appendHoldDecision(line)`} {
		if !strings.Contains(string(h), want) {
			t.Errorf("hold_recovery_windows.go does not use %s", want)
		}
	}
	if regexp.MustCompile(`os\.WriteFile\(filepath\.Join\(dir, (servicesBeforeName|pinOwnerName)`).Match(h) {
		t.Error("a recovery file is written directly again")
	}
}

// ★ R5: a failed removal leaves the services stopped; a service an administrator had disabled stays disabled;
// with no record only the agent is put back.
func TestAFailedRemovalAndDisabledServicesAreLeftAlone(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nfunc doAfterFailedChange\(.*?\n\}\n`).Find(src(t, "fail_closed_hold_windows.go"))
	if !regexp.MustCompile(`(?s)if strings\.EqualFold\(strings\.TrimSpace\(removing\), "ALL"\) \{\s*if afterSteerDisabled\(\) \{.*?return nil\s*\}\s*\} else if ok, err := afterRestoreServices\(\)`).Match(body) {
		t.Error("a failed removal restarts the services")
	}
	restore := regexp.MustCompile(`(?s)\nfunc restoreServicesAndStart\(.*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	disabled := regexp.MustCompile(`(?s)if ok && want == windows\.SERVICE_DISABLED && name != "DsseSteer" \{.*?\n\t\t\}\n`).Find(restore)
	if !regexp.MustCompile(`(?s)if cfg\.StartType != windows\.SERVICE_DISABLED \{\s*cfg\.StartType = windows\.SERVICE_DISABLED.*?UpdateConfig\(cfg\).*?s\.Close\(\)\s*continue`).Match(disabled) ||
		regexp.MustCompile(`\.Start\(\)`).Match(disabled) {
		t.Error("a recorded disabled helper service is changed or started")
	}
	if !regexp.MustCompile(`(?s)if !ok && name != "DsseSteer" \{\s*(//[^\n]*\n\s*)*s\.Close\(\)\s*continue`).Match(restore) {
		t.Error("with no record, services other than the agent are changed or started")
	}
	wxs := src(t, "../../DsseAgent.wxs")
	if strings.Count(string(wxs), `--after-failed-change --install-dir &quot;[INSTALLDIR].&quot; --removing &quot;[REMOVE]&quot;`) != 2 {
		t.Error("the package does not tell the after-failure step whether the session was a removal")
	}
}

// ★ ELEVENTH REVIEW, S1: the keeper ends with "no hold" only when both questions were answered with nothing.
func TestTheKeeperDoesNotTakeAnUnreadableHoldForNone(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nfunc doKeepHoldUntilSteering\(.*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if !regexp.MustCompile(`(?s)n, _, perr := failclosedhold\.Present\(\)\s*pinned, pinErr := failclosedhold\.Pinned\(\)\s*if perr == nil && pinErr == nil && n == 0 && !pinned \{`).Match(body) {
		t.Error("the keeper reads an unreadable hold as none and ends")
	}
}

// ★ ELEVENTH REVIEW, S2: the start types are recorded once per change, while the old services still exist
// (CaptureBeforeUpgrade); a later step does not replace that record; a recorded "disabled" is written back.
func TestTheStartTypesAreTheOnesBeforeThePackageRecreatedTheServices(t *testing.T) {
	if !regexp.MustCompile(`(?s)func doCaptureBeforeUpgrade\(\) error \{\s*(//[^\n]*\n\s*)*recordServiceStartTypes\(true\)`).Match(src(t, "capture_before_upgrade_windows.go")) {
		t.Error("the start types are not recorded before the old services are removed")
	}
	rec := regexp.MustCompile(`(?s)\nfunc recordServicesFor\(force bool, owner string\).*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if !regexp.MustCompile(`(?s)if old, err := readServicesRecord\(\); err == nil \{\s*if !force \{\s*return`).Match(rec) {
		t.Error("a later step replaces the record taken before the services were recreated")
	}
	restore := regexp.MustCompile(`(?s)\nfunc restoreServicesAndStart\(.*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if !regexp.MustCompile(`(?s)if len\(errs\) == 0 && !owned \{\s*(//[^\n]*\n\s*)*removeHoldFile\(servicesBeforeName\)`).Match(restore) {
		t.Error("a used record is not removed, and a later failure would restore an old one")
	}
}

// R3: filterState, the agent's pin check and Present do not read "could not ask" as "not there".
func TestUnreadableWFPIsNotReadAsAbsent(t *testing.T) {
	hw := src(t, "../../../failclosedhold/hold_windows.go")
	state := regexp.MustCompile(`(?s)\nfunc filterState\(.*?\n\}\n`).Find(hw)
	if !regexp.MustCompile(`(?s)case uint32\(r\) == fwpEFilterMissing:\s*return false, true\s*default:\s*return false, false`).Match(state) {
		t.Error("filterState reads something other than FWP_E_FILTER_NOT_FOUND as 'not there'")
	}
	if !regexp.MustCompile(`(?s)func filterExists\(.*?return there \|\| !known`).Match(hw) {
		t.Error("the agent's pin check reads an unreadable pin as absent")
	}
	if !regexp.MustCompile(`(?s)func Present\(\).*?if !known \{\s*return filters, false, fmt\.Errorf`).Match(hw) {
		t.Error("Present counts an unreadable row as absent")
	}
}

// R4/T1: the pin owner is read through failclosedhold.PinOwner, which verifies the folder and the file first.
func TestThePinOwnerIsReadOnlyOnceVerified(t *testing.T) {
	lw := src(t, "../../../failclosedhold/lift_windows.go")
	body := regexp.MustCompile(`(?s)\nfunc PinOwner\(\) string \{.*?\n\}\n`).Find(lw)
	if !regexp.MustCompile(`(?s)rollbackstore\.VerifyStoreAndPackage\(filepath\.Dir\(p\), p\); err != nil \{\s*return ""\s*\}.*?os\.ReadFile\(p\)`).Match(body) {
		t.Error("the pin owner is read before it is verified")
	}
}
