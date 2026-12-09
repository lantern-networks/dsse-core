//go:build windows

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"golang.org/x/sys/windows"
)

// ★ Seventh review, P2 (2026-12-07): a new release-tool folder is created owned by Administrators with a
// protected SYSTEM/Administrators DACL from the start, not made first and permissioned afterwards.
func TestANewReleaseToolFolderIsBornOwnedByAdministratorsAndProtected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fail-closed-hold")
	if err := ensureReleaseToolDir(dir); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if !owner.Equals(admins) {
		t.Errorf("owner is %s, want Administrators", owner)
	}
	control, _, _ := sd.Control()
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the DACL is not protected; %ProgramData%'s permissive entries would flow in")
	}
	if got := sd.String(); !regexp.MustCompile(`D:P\(A;OICI;FA;;;SY\)\(A;OICI;FA;;;BA\)$`).MatchString(got) {
		t.Errorf("descriptor %s, want exactly SYSTEM and Administrators full control", got)
	}
}

// An existing folder is NOT re-permissioned: who owns it is evidence, and resetting the DACL would hide it. It is
// judged by rollbackstore.VerifyStoreAndPackage before anything is written, and the tool after.
func TestAnExistingReleaseToolFolderIsVerifiedNotRepermissioned(t *testing.T) {
	dir := t.TempDir() // exists; owned by whoever runs the tests
	before, _ := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err := ensureReleaseToolDir(dir); err != nil {
		t.Fatal(err)
	}
	after, _ := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if before.String() != after.String() {
		t.Fatalf("an existing folder was re-permissioned: %s -> %s", before, after)
	}
	b, err := os.ReadFile("fail_closed_hold_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)\nfunc placeHoldReleaseTool\(\).*?\n\}\n`).Find(b)
	if body == nil {
		t.Fatal("placeHoldReleaseTool not found")
	}
	if !regexp.MustCompile(`(?s)ensureReleaseToolDir\(dir\).*?rollbackstore\.VerifyStoreAndPackage\(dir, ""\).*?os\.CreateTemp\(dir, .*?f\.Sync\(\).*?claimForAdministrators\(tmp\).*?rollbackstore\.VerifyStoreAndPackage\(dir, tmp\).*?durablefile\.Replace\(tmp, tool\).*?rollbackstore\.VerifyStoreAndPackage\(dir, tool\)`).Match(body) {
		t.Error("the folder is not verified before writing, or the copy is not created exclusively, claimed and verified BEFORE it is renamed into place")
	}
	if regexp.MustCompile(`tool \+ "\.new"|os\.WriteFile\(`).Match(body) {
		t.Error("the copy is written to a fixed or reusable name (ninth review: a leftover file there could be reused)")
	}
	if !regexp.MustCompile(`(?s)if !keep \{\s*_ = os\.Remove\(tmp\)`).Match(body) {
		t.Error("a copy that fails verification is not removed")
	}
	if regexp.MustCompile(`setProtectedFileDACL|MkdirAll`).Match(body) {
		t.Error("placeHoldReleaseTool re-permissions or creates the folder outside ensureReleaseToolDir")
	}
}

// ★ Seventh review, P1: every path that stops the redirect for a version change or its rollback places the hold
// first, and does not stop the redirect if it cannot.
func TestStoppingTheRedirectForAChangeOrItsRollbackPlacesTheHoldFirst(t *testing.T) {
	b, err := os.ReadFile("uninstall_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)
func stopSteeringUnderHold\(dir string, pinned bool\) error \{.*?
\}
`).Find(b)
	if body == nil {
		t.Fatal("stopSteeringUnderHold not found")
	}
	if !regexp.MustCompile(`(?s)if _, err := holdFailClosed\(dir, pinned\); err != nil \{\s*return .*?recoverInstallerNetwork\(`).Match(body) {
		t.Error("the redirect is stopped without placing the hold first, or the stop carries on when it cannot")
	}
	// ★ Ninth review, P1: the rollback pins it, so a new agent arming meanwhile cannot lift it; forward does not,
	// so the new agent can.
	if !regexp.MustCompile(`(?s)func doHoldIncompleteUninstall\(dir string\) error \{.*?return stopSteeringUnderHold\(dir, true\)`).Match(b) {
		t.Error("the rollback does not place the hold pinned")
	}
	if !regexp.MustCompile(`func prepareDriverReplacement\(dir string\) error \{ return stopSteeringUnderHold\(dir, false\) \}`).Match(b) {
		t.Error("the forward driver replacement pins the hold, and the new agent could never lift it")
	}
	h, err := os.ReadFile("fail_closed_hold_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	after := regexp.MustCompile(`(?s)
func doAfterFailedChange\(.*?
\}
`).Find(h)
	// U1: the installer's own pin (no owner) is claimed for its keeper, which lifts it once steering is confirmed.
	if !regexp.MustCompile(`(?s)claimAfterFailedChange\(\).*?afterStartKeeper\(0, owner\)`).Match(after) {
		t.Error("after the rollback the installer's pin is not handed to a keeper, so the hold could never be lifted")
	}
	if !regexp.MustCompile(`(?s)if pinned \{\s*place = failclosedhold\.PlacePinned`).Match(h) {
		t.Error("a pinned hold is not placed with PlacePinned")
	}
}

// The agent lifts the hold only when the installer has not pinned it.
func TestTheAgentDoesNotLiftAPinnedHold(t *testing.T) {
	b, err := os.ReadFile("../../../steer/fail_closed_hold_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`failclosedhold\.ReleaseUnlessPinned\(\)`).Match(b) || regexp.MustCompile(`failclosedhold\.Release\(\)`).Match(b) {
		t.Error("the agent's lift does not respect the installer's pin")
	}
}
