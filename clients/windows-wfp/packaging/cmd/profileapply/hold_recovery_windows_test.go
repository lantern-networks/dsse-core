//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// L1: the Start menu item asks for elevation, points at the tool with the release flag, and nobody but SYSTEM
// and Administrators can change it (so the target an administrator runs cannot be swapped).
func TestTheReleaseShortcutAsksForElevationAndOnlyAdministratorsCanChangeIt(t *testing.T) {
	dir := t.TempDir()
	lnk := filepath.Join(dir, "release.lnk")
	t.Setenv("DSSE_TEST_LNK", lnk)
	saved := releaseShortcutPath
	releaseShortcutPath = func() string { return lnk }
	defer func() { releaseShortcutPath = saved }()
	tool := filepath.Join(os.Getenv("SystemRoot"), `System32\whoami.exe`) // any existing program stands in
	if err := createReleaseShortcut(tool); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(lnk)
	if err != nil {
		t.Fatal(err)
	}
	if b[0x15]&0x20 == 0 {
		t.Error("the shortcut is not marked run-as-administrator (SLDF_RUNAS_USER)")
	}
	// Read back the way the shell reads it.
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-Command",
		"$l=(New-Object -ComObject WScript.Shell).CreateShortcut($env:DSSE_TEST_LNK); $l.TargetPath; $l.Arguments").Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.ToLower(string(out))
	// The target is the system's cmd.exe (a standard user's shell must be able to resolve it before elevating),
	// running the tool given with the release flag.
	if !strings.Contains(got, `\system32\cmd.exe`) || !strings.Contains(got, strings.ToLower(tool)) ||
		!strings.Contains(got, "--release-fail-closed-hold") || !strings.Contains(got, "/d /c ") {
		t.Errorf("the shortcut does not start cmd.exe running the release tool with --release-fail-closed-hold:\n%s", out)
	}
	sd, err := windows.GetNamedSecurityInfo(lnk, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if !owner.Equals(admins) {
		t.Errorf("owner %s, want Administrators (an owner can re-permission it)", owner)
	}
	if got := sd.String(); !regexp.MustCompile(`D:P[A-Z]*\(A;;FA;;;SY\)\(A;;FA;;;BA\)\(A;;0x1200a9;;;BU\)$`).MatchString(got) {
		t.Errorf("descriptor %s: users must only read it", got)
	}
}

func src(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// L2: the start types are recorded before the installer disables the services, so they can be put back.
func TestTheStartTypesAreRecordedBeforeTheServicesAreDisabled(t *testing.T) {
	if !regexp.MustCompile(`(?s)func holdInstallerServices\(\) error \{\s*(//[^\n]*\n\s*)*recordServiceStartTypes\(false\)`).Match(src(t, "uninstall_windows.go")) {
		t.Error("holdInstallerServices disables the services without recording what they were")
	}
}

// L2/L4: the keeper lifts the pin and the hold only when no installer is running AND the driver confirms
// steering; otherwise it keeps them and says so.
func TestTheKeeperLiftsOnlyWhenNoInstallerRunsAndSteeringIsConfirmed(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nfunc doKeepHoldUntilSteering\(.*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if body == nil {
		t.Fatal("doKeepHoldUntilSteering not found")
	}
	if !regexp.MustCompile(`(?s)for installerRunning\(\) && time\.Now\(\)\.Before\(deadline\)`).Match(body) {
		t.Error("the keeper does not wait for the installer to finish")
	}
	if !regexp.MustCompile(`(?s)lift, why = liftAfterFailedChange\(wfpstate\.Read\(\)\)\s*if lift && !installerRunning\(\) \{\s*done, err := liftUnderLock\(owner\)`).Match(body) {
		t.Error("the keeper lifts without both conditions, or not through liftUnderLock")
	}
	if strings.Contains(string(body), "failclosedhold.Release(") {
		t.Error("the keeper lifts the hold outside liftUnderLock")
	}
	if !regexp.MustCompile(`recordHoldDecision\(true, "keeper", "kept", why\)`).Match(body) {
		t.Error("a keeper that gives up does not record that the hold was kept")
	}
}

// L2/L4: the keeper is started only from the verified release tool, by the installer and the updater.
func TestTheKeeperRunsOnlyFromTheVerifiedReleaseTool(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nfunc startKeeper\(.*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if !regexp.MustCompile(`(?s)rollbackstore\.VerifyStoreAndPackage\(filepath\.Dir\(tool\), tool\).*?return .*?keeperCopy\(tool\).*?exec\.Command\(keeper, "--keep-hold-until-steering"`).Match(body) {
		t.Error("the keeper is started without verifying the release tool first")
	}
}

// L1: the hold's status no longer counts the pin as a filter ("9/8" in the lab), and says whether it is pinned.
func TestTheStatusShowsThePinSeparately(t *testing.T) {
	if !regexp.MustCompile(`pinned=%t`).Match(src(t, "fail_closed_hold_windows.go")) {
		t.Error("the status does not say whether the hold is pinned")
	}
	hw := src(t, "../../../failclosedhold/hold_windows.go")
	present := regexp.MustCompile(`(?s)\nfunc Present\(\).*?\n\}\n`).Find(hw)
	if present == nil || regexp.MustCompile(`ReleaseKeys\(\)`).Match(present) || !regexp.MustCompile(`range Filters\(\)`).Match(present) {
		t.Error("Present counts more than the hold's own filters")
	}
}

// L1: every decision after a failed change is recorded where only administrators can read and write, and in
// the event log.
func TestHoldDecisionsGoToTheAdministratorsFolderAndTheEventLog(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nvar recordHoldDecision = func\(.*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if !regexp.MustCompile(`(?s)appendHoldDecision\(line\).*?eventlog\.Open\(eventSource\)`).Match(body) {
		t.Error("decisions are not written to the release tool folder and the event log")
	}
}

// F2: a hold placed for the updater is pinned and its owner recorded — R14-9: only once the pin is in place.
func TestAnUpdatersHoldIsPinnedAndOwned(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nfunc doHoldFailClosedFor\(.*?\n\}\n`).Find(src(t, "fail_closed_hold_windows.go"))
	if !regexp.MustCompile(`(?s)forChangeHold\(installDir, true\).*?pinOwnerWrite\(owner\)`).Match(body) {
		t.Error("an updater's hold is not recorded and pinned")
	}
}

// ★ F3 (2026-12-07): only "not found" means no installer; anything else is read as one running.
func TestAMutexThatCannotBeOpenedIsReadAsAnInstallerRunning(t *testing.T) {
	if installerRunningFrom(0, windows.ERROR_FILE_NOT_FOUND) {
		t.Error("not found read as running")
	}
	for _, e := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_INVALID_HANDLE, windows.ERROR_NOT_ENOUGH_MEMORY} {
		if !installerRunningFrom(0, e) {
			t.Errorf("%v read as no installer running; the keeper would lift", e)
		}
	}
}

// F4: the keeper started from an installer's custom action asks to leave the installer's job.
func TestTheKeeperAsksToLeaveTheInstallersJob(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nfunc startKeeper\(.*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if !regexp.MustCompile(`CREATE_BREAKAWAY_FROM_JOB`).Match(body) {
		t.Error("the keeper is not started out of the installer's job")
	}
}

// T1: the keeper's lift is the lock around the one shared decision.
func TestTheKeeperLiftsThroughTheSharedDecisionUnderTheLock(t *testing.T) {
	body := regexp.MustCompile(`(?s)\nfunc liftUnderLock\(owner string\).*?\n\}\n`).Find(src(t, "hold_recovery_windows.go"))
	if !regexp.MustCompile(`(?s)failclosedhold\.Lock\(.*?defer unlock\(\).*?failclosedhold\.LiftHeld\(owner\)`).Match(body) ||
		regexp.MustCompile(`failclosedhold\.Release\(`).Match(body) {
		t.Error("the keeper does not lift through failclosedhold.LiftHeld under the lock")
	}
}

// T2: the updater's change records the services, bound to its token, before any installer; the keeper of that
// change puts recorded-disabled helpers back to disabled and stops them; a record with an owner is not replaced by
// the package's CaptureBeforeUpgrade.
func TestTheUpdatersChangeRecordsAndRestoresDisabledHelpers(t *testing.T) {
	f := src(t, "fail_closed_hold_windows.go")
	if !regexp.MustCompile(`(?s)func doHoldFailClosedFor\(.*?forChangeRecordServices\(true, owner\).*?pinOwnerWrite\(owner\)`).Match(f) {
		t.Error("the updater's change does not record the services before placing its hold")
	}
	h := src(t, "hold_recovery_windows.go")
	rec := regexp.MustCompile(`(?s)\nfunc recordServicesFor\(.*?\n\}\n`).Find(h)
	if !regexp.MustCompile(`(?s)if owner == "" && old\.Owner != "" && time\.Since\(old\.Taken\) < 2\*time\.Hour \{\s*return`).Match(rec) {
		t.Error("CaptureBeforeUpgrade replaces the record of a change the updater is running")
	}
	enf := regexp.MustCompile(`(?s)\nfunc enforceRecordedHelpers\(.*?\n\}\n`).Find(h)
	if !regexp.MustCompile(`(?s)rec\.Owner != owner.*?rec\.Types\[name\] != windows\.SERVICE_DISABLED.*?cfg\.StartType = windows\.SERVICE_DISABLED.*?s\.Control\(svc\.Stop\)`).Match(enf) ||
		regexp.MustCompile(`\.Start\(\)`).Match(enf) {
		t.Error("the keeper does not put recorded-disabled helpers back to disabled and stopped (or starts something)")
	}
	keeper := regexp.MustCompile(`(?s)\nfunc doKeepHoldUntilSteering\(.*?\n\}\n`).Find(h)
	if !regexp.MustCompile(`(?s)enforceRecordedHelpers\(owner\).*?n, _, perr := failclosedhold\.Present\(\)`).Match(keeper) {
		t.Error("the keeper does not enforce the record before anything else")
	}
}
