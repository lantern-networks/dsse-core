//go:build windows

package updateplatform

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ★ Seventh review (2026-12-07): the updater clears the redirect before the installer runs, so on a fail-closed
// endpoint the hold has to be in place before Disarm clears anything — and if it cannot be placed, nothing is
// cleared.
func TestDisarmPlacesTheHoldBeforeClearingAndRefusesWithoutIt(t *testing.T) {
	dir := t.TempDir()
	steer := filepath.Join(dir, "dsse-steer.exe")
	if err := os.WriteFile(steer, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := holdBeforeDisarm
	defer func() { holdBeforeDisarm = saved }()

	var asked string
	holdBeforeDisarm = func(pa, installDir, _ string) error {
		asked = pa
		return errors.New("FwpmFilterAdd0 refused")
	}
	p := &Platform{SteerExe: steer}
	err := p.Disarm()
	if err == nil || !strings.Contains(err.Error(), "NOT taken down") {
		t.Fatalf("Disarm with no hold = %v, want a refusal that says nothing was cleared", err)
	}
	if asked != filepath.Join(dir, "profileapply.exe") {
		t.Fatalf("the hold was asked of %q, want the profileapply beside the agent", asked)
	}

	// With the hold placed, Disarm goes on to clear the redirect (here: tries to start the agent, which is not a
	// real program, so it fails there — after the hold, not instead of it).
	holdBeforeDisarm = func(string, string, string) error { return nil }
	err = p.Disarm()
	if err == nil || strings.Contains(err.Error(), "NOT taken down") || !strings.Contains(err.Error(), "to disarm") {
		t.Fatalf("Disarm with the hold placed = %v, want it to go on to clearing the redirect", err)
	}
}

// ★ Ninth review, P1 (2026-12-07): Disarm runs only on a fail-open endpoint, so the hold that a fail-closed
// endpoint needs is placed where every launch goes — immediately before msiexec, in both the update and the
// rollback to a stored package — and not behind any posture check of the updater's own.
func TestEveryInstallerLaunchPlacesTheHoldFirstWhateverThePosture(t *testing.T) {
	b, err := os.ReadFile("platform_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"Execute", "ExecuteRollback"} {
		body := regexp.MustCompile(`(?s)\nfunc \(p \*Platform\) ` + fn + `\(.*?\n\}\n`).Find(b)
		if body == nil {
			t.Fatalf("%s not found", fn)
		}
		if !regexp.MustCompile(`(?s)unlock, token, err := p\.holdBeforeInstaller\(\)\s*if err != nil \{\s*(?://[^\n]*\s*)*return .*?\}\s*defer unlock\(\).*?exec\.Command\(msiexec`).Match(body) {
			t.Errorf("%s launches msiexec without placing the hold first, or carries on when it cannot", fn)
		}
		if regexp.MustCompile(`(?s)if [^\n]*(FailOpen|DisarmBeforeUpdate)[^\n]*\{[^}]*holdBeforeInstaller`).Match(body) {
			t.Errorf("%s places the hold only on one posture", fn)
		}
	}
}

// ★ L3 (2026-12-07): a rollback to a stored, OLDER package passes REINSTALLMODE=amus, or Windows Installer keeps
// the newer profileapply.exe and the older package's deferred actions fail with 2753 (reproduced on this box).
func TestARollbackForcesTheOlderFilesBackSoItDoesNotFailWith2753(t *testing.T) {
	args := strings.Join(rollbackInstallerArgs(`C:\x\dsse-agent-0.5.0.msi`), " ")
	for _, want := range []string{"/i", "/qn", "/norestart", RollbackProperty + "=1", "REINSTALLMODE=amus"} {
		if !strings.Contains(args, want) {
			t.Errorf("rollback command line %q lacks %s", args, want)
		}
	}
	b, err := os.ReadFile("platform_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)\nfunc \(p \*Platform\) ExecuteRollback\(.*?\n\}\n`).Find(b)
	if !regexp.MustCompile(`exec\.Command\(msiexec, rollbackInstallerArgs\(pkg\)\.\.\.\)`).Match(body) {
		t.Error("ExecuteRollback does not launch with rollbackInstallerArgs")
	}
}

// ★ F2 (2026-12-07): the hold for an installer is placed under the machine-wide hold lock, PINNED with a fresh
// owner token, and the lock is held until the installer and its keeper have been started (the caller defers the
// unlock). A failure to place the hold releases the lock.
func TestTheHoldForAnInstallerIsPinnedForItsOwnChangeUnderTheLock(t *testing.T) {
	dir := t.TempDir()
	steer := filepath.Join(dir, "dsse-steer.exe")
	if err := os.WriteFile(steer, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	savedLock, savedHold := holdLock, holdBeforeDisarm
	defer func() { holdLock, holdBeforeDisarm = savedLock, savedHold }()
	var order []string
	holdLock = func(time.Duration) (func(), error) {
		order = append(order, "lock")
		return func() { order = append(order, "unlock") }, nil
	}
	var owner string
	holdBeforeDisarm = func(_, _ string, o string) error {
		owner = o
		order = append(order, "hold")
		return nil
	}
	p := &Platform{SteerExe: steer}
	unlock, token, err := p.holdBeforeInstaller()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 32 || owner != token {
		t.Fatalf("the hold was placed for owner %q, the token is %q", owner, token)
	}
	if strings.Join(order, ",") != "lock,hold" {
		t.Fatalf("order %v: the lock must be taken before the hold and still be held when the installer starts", order)
	}
	unlock()
	if order[len(order)-1] != "unlock" {
		t.Fatal("the lock is not released by the returned function")
	}
	_, token2, _ := p.holdBeforeInstaller()
	if token2 == token {
		t.Fatal("two changes got the same owner token")
	}

	order = nil
	holdBeforeDisarm = func(string, string, string) error { return errors.New("refused") }
	if _, _, err := p.holdBeforeInstaller(); err == nil {
		t.Fatal("a hold that could not be placed was not refused")
	}
	if strings.Join(order, ",") != "lock,unlock" {
		t.Fatalf("order %v: a refused hold must release the lock", order)
	}
}

// ★ ELEVENTH REVIEW, S4 (with R2/R6): every installer launch prepares the keeper's copy BEFORE msiexec — and
// launches nothing if it cannot — then starts that copy with the installer's PID, or with none if msiexec could not
// start; a keeper that cannot be started is recorded.
func TestTheKeeperIsPreparedBeforeTheInstallerAndStartedWithItsPID(t *testing.T) {
	b, err := os.ReadFile("platform_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"Execute", "ExecuteRollback"} {
		body := regexp.MustCompile(`(?s)\nfunc \(p \*Platform\) ` + fn + `\(.*?\n\}\n`).Find(b)
		order := `(?s)defer unlock\(\).*?keeper, kerr := prepareHoldKeeper\(\)\s*if kerr != nil \{\s*(?:return (?:markIfNothingLeft\()?|refusal := )refuseWithoutKeeper\(` +
			`.*?exec\.Command\(msiexec.*?if err := cmd\.Start\(\); err != nil \{.*?startPreparedKeeper\(keeper, 0, token\); kerr != nil \{\s*recordKeeperFailure\(kerr\)` +
			`.*?startPreparedKeeper\(keeper, cmd\.Process\.Pid, token\); kerr != nil \{\s*recordKeeperFailure\(kerr\)`
		if !regexp.MustCompile(order).Match(body) {
			t.Errorf("%s: the keeper is not prepared before msiexec and started with its PID (or with none on a failed launch)", fn)
		}
		if strings.Contains(string(body), "startHoldKeeper(") {
			t.Errorf("%s: the release tool is still run after msiexec has started", fn)
		}
	}
	prep := regexp.MustCompile(`(?s)\nvar prepareHoldKeeper = func\(.*?\n\}\n`).Find(b)
	if !regexp.MustCompile(`(?s)os\.Stat\(tool\); err != nil \{\s*if errors\.Is\(err, fs\.ErrNotExist\) \{\s*return "", nil\s*\}\s*return "", fmt\.Errorf`).Match(prep) {
		t.Error("S3: a release tool that cannot be read is taken for one that is not there")
	}
	if !regexp.MustCompile(`(?s)VerifyStoreAndPackage\(dir, tool\).*?"--prepare-keeper".*?VerifyStoreAndPackage\(dir, keeper\)`).Match(prep) {
		t.Error("the tool and its copy are not verified")
	}
}

// S4/T1/T3: with no keeper, nothing is launched; the hold is lifted only through the one decision every lifter makes
// (failclosedhold.LiftHeld, here a stand-in, so this machine's WFP is never touched), for this change's token;
// otherwise it stays and that is recorded.
func TestWithoutAKeeperTheHoldIsLiftedOnlyByTheSharedDecision(t *testing.T) {
	savedRec, savedLift := recordKeeperFailure, liftHeld
	defer func() { recordKeeperFailure, liftHeld = savedRec, savedLift }()
	recorded := 0
	recordKeeperFailure = func(error) { recorded++ }
	var asked string
	liftHeld = func(owner string) (bool, string, error) { asked = owner; return false, "an installer is running", nil }
	err := refuseWithoutKeeper(errors.New("copy refused"), "install 9.9.9", "T1")
	if err == nil || !strings.Contains(err.Error(), "nothing was launched") || !strings.Contains(err.Error(), "the hold stays") || recorded != 1 {
		t.Fatalf("kept: %v (recorded %d)", err, recorded)
	}
	if asked != "T1" {
		t.Fatalf("the decision was asked for %q, not this change's token", asked)
	}
	liftHeld = func(string) (bool, string, error) { return true, "steering is back", nil }
	recorded = 0
	err = refuseWithoutKeeper(errors.New("copy refused"), "install 9.9.9", "T1")
	if err == nil || !strings.Contains(err.Error(), "the hold was lifted") || recorded != 0 {
		t.Fatalf("lifted: %v (recorded %d)", err, recorded)
	}
	b, rerr := os.ReadFile("platform_windows.go")
	if rerr != nil {
		t.Fatal(rerr)
	}
	body := regexp.MustCompile(`(?s)\nfunc refuseWithoutKeeper\(.*?\n\}\n`).Find(b)
	if regexp.MustCompile(`failclosedhold\.Release\(|wfpstate\.Read\(`).Match(body) {
		t.Error("refuseWithoutKeeper decides or lifts on its own, outside the shared decision")
	}
}
