//go:build windows

package main

// hold_recovery_windows.go — what follows a failed or cancelled version change that kept the fail-closed hold.
//
// ★ MEASURED 2026-12-07 (the afternoon lab on sa.lab051). Twice the hold did its job and kept a fail-closed
// endpoint closed after a failed change — and both times the endpoint then stayed closed until a person
// pasted a long command into an elevated prompt, because:
//   - the rollback leaves the restored version's services Stopped and Disabled, so nothing steers and the hold
//     blocks everything (L2);
//   - when the package that failed was the OLD one (the updater's rollback to a stored 0.5.0), its after-failure
//     step does not know the pin this version's rollback placed, so nothing ever lifted it (L4);
//   - nothing told the person where the way out was (L1).
//
// So after a failed change that keeps the hold, the restored version's services are put back to the start types
// they had and DsseSteer is started; a KEEPER — this same signed program, from the administrator-only release
// tool folder, running as the SYSTEM process that started it — waits until no installer is running and the
// callout driver confirms a redirect armed by a running agent, and only then lifts the pin and the hold. Until
// then the hold stays. Nothing here gives a way to lift the hold to anyone who is not already an elevated
// administrator or SYSTEM: the keeper is started only by the installer and the updater, both SYSTEM; the Start
// menu item runs the release tool, which needs elevation to change WFP and asks for it; no time limit lifts
// anything (the operator, 2026-12-07: lifting steering must stay impossible from a compromised endpoint).

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/failclosedhold"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/rollbackstore"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/wfpstate"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// eventSource is the Application log source DSSE writes under.
const eventSource = "DSSE"

// holdDecisionsName is the file in the release tool folder (SYSTEM and Administrators only) that keeps every
// decision about the hold made after a failed change, with its reason.
const holdDecisionsName = "decisions.log"

// servicesBeforeName records the start types the services had before an installer disabled them.
const servicesBeforeName = "services-before.json"

var heldServices = []string{"DsseSteer", "DsseWatchdog", "DsseUpdater"}

func holdToolDir() string { return filepath.Dir(holdReleaseToolPath(escrowDir())) }

// recordHoldDecision appends one line to the decisions file and writes it to the Application event log. Neither
// failing stops anything: these are for the person who has to recover the endpoint.
var recordHoldDecision = func(warning bool, step, decision, why string) {
	line := fmt.Sprintf("%s step=%s decision=%s why=%q", time.Now().UTC().Format(time.RFC3339Nano), step, decision, why)
	fmt.Println("profileapply: " + line)
	appendHoldDecision(line)
	msg := fmt.Sprintf("DSSE fail-closed hold: %s — %s (%s).", decision, why, step)
	if decision == "kept" {
		msg += " This computer refuses network connections until DSSE is steering again. An administrator can lift " +
			"the hold from the Start menu item \"" + strings.TrimSuffix(failclosedhold.ReleaseShortcutName, ".lnk") +
			"\", or with: " + holdReleaseCommand(holdReleaseToolPath(escrowDir()))
	}
	_ = eventlog.InstallAsEventCreate(eventSource, eventlog.Info|eventlog.Warning|eventlog.Error)
	if l, err := eventlog.Open(eventSource); err == nil {
		if warning {
			_ = l.Warning(1001, msg)
		} else {
			_ = l.Info(1000, msg)
		}
		_ = l.Close()
	}
}

// --- the services the rollback disabled ---------------------------------------------------------------------

// recordServiceStartTypes saves the services' start types before an installer disables them, so they can be put
// back. A record is not overwritten with a state that is already disabled (a second hold in the same change).
func recordServiceStartTypes(force bool) { _ = recordServicesFor(force, "") }

// servicesRecord is what the services were before a change: start types, whether each was running, and — for a
// change the updater made — the change's owner token and when it was taken.
type servicesRecord struct {
	Owner   string            `json:"owner,omitempty"`
	Taken   time.Time         `json:"taken"`
	Types   map[string]uint32 `json:"types"`
	Running map[string]bool   `json:"running"`
}

// recordServicesFor writes the record. force replaces an existing one — except that a record bound to a change the
// updater started less than two hours ago is not replaced by one without an owner (CaptureBeforeUpgrade of the
// package that change runs). Without force, an existing record is kept.
//
// ★ TWELFTH REVIEW, T2: the updater records, for its own change, before it launches any installer — a rollback to
// 0.5.0 runs a package with no CaptureBeforeUpgrade, which recreates the helper services as automatic and starts
// them; this change's keeper puts back what was recorded.
func recordServicesFor(force bool, owner string) (recorded bool) {
	if old, err := readServicesRecord(); err == nil {
		if !force {
			return old.Owner == owner && owner != ""
		}
		if owner == "" && old.Owner != "" && time.Since(old.Taken) < 2*time.Hour {
			return old.Owner == owner && owner != ""
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	rec := servicesRecord{Owner: owner, Taken: time.Now().UTC(), Types: map[string]uint32{}, Running: map[string]bool{}}
	for _, name := range heldServices {
		s, err := m.OpenService(name)
		if err != nil {
			continue
		}
		if cfg, err := s.Config(); err == nil {
			rec.Types[name] = cfg.StartType
		}
		if st, err := s.Query(); err == nil {
			rec.Running[name] = st.State != svc.Stopped
		}
		s.Close()
	}
	if t, ok := rec.Types["DsseSteer"]; !ok || t == windows.SERVICE_DISABLED {
		return false
	}
	b, _ := json.Marshal(rec)
	return writeHoldFile(servicesBeforeName, b) == nil && owner != ""
}

// readServicesRecord reads the record, verified; a record in the earlier form (a bare map of start types) is
// read as one with no owner.
func readServicesRecord() (servicesRecord, error) {
	var rec servicesRecord
	b, err := readHoldFile(servicesBeforeName)
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(b, &rec); err != nil || rec.Types == nil {
		types := map[string]uint32{}
		if err := json.Unmarshal(b, &types); err != nil {
			return rec, err
		}
		rec = servicesRecord{Types: types}
	}
	return rec, nil
}

// enforceRecordedHelpers puts back, for the change owner, the helper services the record says were disabled:
// disabled again, and stopped if the package started them. Nothing is enabled or started here.
func enforceRecordedHelpers(owner string) (verified bool, err error) {
	rec, err := readServicesRecord()
	if err != nil || owner == "" || rec.Owner != owner {
		return false, nil
	}
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	var errs []error
	verified = true
	for _, name := range heldServices {
		if name == "DsseSteer" || rec.Types[name] != windows.SERVICE_DISABLED {
			continue
		}
		s, err := m.OpenService(name)
		if err != nil {
			continue // not installed: it cannot run
		}
		if cfg, err := s.Config(); err == nil && cfg.StartType != windows.SERVICE_DISABLED {
			cfg.StartType = windows.SERVICE_DISABLED
			if err := s.UpdateConfig(cfg); err != nil {
				errs = append(errs, fmt.Errorf("%s start type: %w", name, err))
			}
		}
		if st, err := s.Query(); err == nil && st.State != svc.Stopped && !rec.Running[name] {
			if _, err := s.Control(svc.Stop); err != nil {
				errs = append(errs, fmt.Errorf("stop %s: %w", name, err))
			}
		}
		// ★ U2: confirmed by asking the SCM again — disabled, and (if it was stopped) stopped.
		if !helperConfirmed(s, rec.Running[name]) {
			verified = false
		}
		s.Close()
	}
	return verified && len(errs) == 0, errors.Join(errs...)
}

// helperConfirmed asks the SCM whether a helper is disabled and, unless it was running before, stopped — waiting
// up to helperStopWait for a stop to take effect.
func helperConfirmed(s *mgr.Service, wasRunning bool) bool {
	end := time.Now().Add(helperStopWait)
	for {
		cfg, cerr := s.Config()
		st, qerr := s.Query()
		if cerr == nil && qerr == nil && cfg.StartType == windows.SERVICE_DISABLED && (wasRunning || st.State == svc.Stopped) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

var helperStopWait = 30 * time.Second

// restoreServicesAndStart puts the services back to the start types recorded before they were disabled (or
// automatic, which is what an enrolled endpoint runs with, when there is no record) and starts DsseSteer. It
// reports whether DsseSteer is now running or starting.
func restoreServicesAndStart() (bool, error) {
	types := map[string]uint32{}
	owned := false
	if rec, err := readServicesRecord(); err == nil {
		types, owned = rec.Types, rec.Owner != ""
	}
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	var errs []error
	started := false
	for _, name := range heldServices {
		s, err := m.OpenService(name)
		if err != nil {
			continue // not installed: nothing to put back
		}
		cfg, err := s.Config()
		if err != nil {
			errs = append(errs, err)
			s.Close()
			continue
		}
		want, ok := types[name]
		if ok && want == windows.SERVICE_DISABLED && name != "DsseSteer" {
			// ★ TENTH REVIEW, P2-5: a service an administrator had disabled stays disabled and is not started.
			// ★ ELEVENTH REVIEW, S2: and is set back to disabled if the package recreated it otherwise.
			if cfg.StartType != windows.SERVICE_DISABLED {
				cfg.StartType = windows.SERVICE_DISABLED
				if err := s.UpdateConfig(cfg); err != nil {
					errs = append(errs, fmt.Errorf("%s start type: %w", name, err))
				}
			}
			// T2: and stopped, if a package started it.
			if st, qerr := s.Query(); qerr == nil && st.State != svc.Stopped {
				if _, err := s.Control(svc.Stop); err != nil {
					errs = append(errs, fmt.Errorf("stop %s: %w", name, err))
				}
			}
			s.Close()
			continue
		}
		if !ok && name != "DsseSteer" {
			// No record: only the agent is put back (R5). The others keep what they have.
			s.Close()
			continue
		}
		if !ok || want == windows.SERVICE_DISABLED {
			want = windows.SERVICE_AUTO_START
		}
		if cfg.StartType == windows.SERVICE_DISABLED || cfg.StartType != want {
			cfg.StartType = want
			if err := s.UpdateConfig(cfg); err != nil {
				errs = append(errs, fmt.Errorf("%s start type: %w", name, err))
			}
		}
		if want == windows.SERVICE_AUTO_START || name == "DsseSteer" {
			if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				errs = append(errs, fmt.Errorf("start %s: %w", name, err))
			} else if name == "DsseSteer" {
				started = true
			}
		}
		s.Close()
	}
	if len(errs) == 0 && !owned {
		// Used: the next change records its own. A record bound to a change is finished by that change's keeper,
		// once the SCM confirms it (U2).
		removeHoldFile(servicesBeforeName)
	}
	return started, errors.Join(errs...)
}

// --- the keeper -------------------------------------------------------------------------------------------------

// installerRunning reports whether a Windows Installer transaction is in progress: the installer holds the
// Global\_MSIExecute mutex for as long as one is.
func installerRunning() bool { return failclosedhold.InstallerRunning() }

// installerRunningFrom reads OpenMutex's answer (failclosedhold.InstallerRunningFrom): only "not found" says no
// installer is running (F3).
var installerRunningFrom = failclosedhold.InstallerRunningFrom

// keeperSettle is how long the keeper waits for the installer to finish, and then for steering to come back.
var (
	keeperInstallerWait = 30 * time.Minute
	keeperSteeringWait  = 15 * time.Minute
	keeperPoll          = 2 * time.Second
)

// doKeepHoldUntilSteering is the keeper. It lifts the pin and the hold only once no installer is running and the
// driver confirms steering (liftAfterFailedChange); it puts the services back first if they were left disabled.
func doKeepHoldUntilSteering(waitPID int, owner string) error {
	if waitPID > 0 {
		if h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(waitPID)); err == nil {
			_, _ = windows.WaitForSingleObject(h, uint32(keeperInstallerWait/time.Millisecond))
			windows.CloseHandle(h)
		}
	}
	deadline := time.Now().Add(keeperInstallerWait)
	for installerRunning() && time.Now().Before(deadline) {
		time.Sleep(keeperPoll)
	}
	// ★ ELEVENTH REVIEW, S1: "no hold" only when both questions were ANSWERED with nothing. A WFP that could not be
	// asked is not an empty one; the keeper goes on, keeps the hold, and asks again below.
	// T2: what this change's record says the helpers were, whatever the package just did to them.
	if _, err := enforceRecordedHelpers(owner); err != nil {
		recordHoldDecision(true, "keeper", "helpers-not-restored", err.Error())
	}
	n, _, perr := failclosedhold.Present()
	pinned, pinErr := failclosedhold.Pinned()
	if perr == nil && pinErr == nil && n == 0 && !pinned {
		recordHoldDecision(false, "keeper", "none", "no fail-closed hold is in place after the installer finished")
		// ★ U2: a fail-open change has no hold, and its record is still put back and finished.
		finishRecord(owner)
		return nil
	}
	if steerDisabled() {
		if ok, err := restoreServicesAndStart(); err != nil || !ok {
			recordHoldDecision(true, "keeper", "services-not-restarted", fmt.Sprintf("the restored version's services could not all be put back (%v)", err))
		} else {
			recordHoldDecision(false, "keeper", "services-restarted", "the restored version's services were put back to their start types and DsseSteer was started")
		}
	}
	end := time.Now().Add(keeperSteeringWait)
	why := ""
	for time.Now().Before(end) {
		lift := false
		lift, why = liftAfterFailedChange(wfpstate.Read())
		if lift && !installerRunning() {
			done, err := liftUnderLock(owner)
			if err != nil {
				recordHoldDecision(true, "keeper", "kept", "steering is back but the hold could not be lifted: "+err.Error())
				return err
			}
			if done {
				recordHoldDecision(false, "keeper", "lifted", why)
				finishRecord(owner)
				return nil
			}
			why = "another change has pinned the hold (an installer the updater started after this keeper)"
		}
		time.Sleep(keeperPoll)
	}
	recordHoldDecision(true, "keeper", "kept", why)
	return nil
}

// liftUnderLock lifts the hold under the machine-wide hold lock, unless another change has pinned it: a pin is
// lifted only by the keeper of the change that placed it (owner), or — with no owner recorded — by a keeper
// with no owner of its own after the installer's after-failure step has unpinned it. done reports a lift.
func liftUnderLock(owner string) (done bool, err error) {
	unlock, err := failclosedhold.Lock(time.Minute)
	if err != nil {
		return false, nil // not free: decide again on the next round
	}
	defer unlock()
	// ★ TWELFTH REVIEW, T1: the one decision every lifter makes (failclosedhold.LiftHeld): no installer running,
	// steering confirmed by a reading taken now under the lock, the pin readable and absent or this change's.
	lifted, _, err := failclosedhold.LiftHeld(owner)
	return lifted, err
}

// pinOwnerName is the file (in the administrator-only release tool folder) naming the change that pinned the hold.
const pinOwnerName = "pin-owner"

func writePinOwner(owner string) error { return writeHoldFile(pinOwnerName, []byte(owner)) }

// pinOwnerWrite is writePinOwner; a variable so that tests never write the real file.
var pinOwnerWrite = writePinOwner

// readPinOwner is failclosedhold.PinOwner: "" when there is no owner, or when the file cannot be shown to be an
// administrator's.
func readPinOwner() string { return failclosedhold.PinOwner() }

func clearPinOwner() { failclosedhold.ClearPinOwner(readPinOwner()) }

// doPrepareKeeper is --prepare-keeper: run as the release tool, it makes a verified keeper copy of itself and prints
// its path for the updater, which starts it once the installer's PID is known (S4).
func doPrepareKeeper() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := verifyHoldPlace(filepath.Dir(self), self); err != nil {
		return fmt.Errorf("this release tool cannot be shown to be an administrator's: %w", err)
	}
	cp, err := keeperCopy(self)
	if err != nil {
		return err
	}
	fmt.Println(cp)
	return nil
}

// keeperCopy copies the release tool to a new keeper-*.exe beside it, as placeHoldReleaseTool copies the tool,
// after removing the copies earlier keepers left that are no longer running (a running one cannot be removed and
// is left).
func keeperCopy(tool string) (string, error) {
	dir := filepath.Dir(tool)
	if old, _ := filepath.Glob(filepath.Join(dir, "keeper-*.exe")); len(old) > 0 {
		for _, o := range old {
			_ = os.Remove(o)
		}
	}
	src, err := os.ReadFile(tool)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "keeper-*.exe")
	if err != nil {
		return "", err
	}
	cp := f.Name()
	_, werr := f.Write(src)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = claimForAdministrators(cp)
	}
	if werr == nil {
		if got, rerr := os.ReadFile(cp); rerr != nil || sha256.Sum256(got) != sha256.Sum256(src) {
			werr = fmt.Errorf("the copy %s does not match the tool (%v)", cp, rerr)
		}
	}
	if werr == nil {
		werr = verifyHoldPlace(dir, cp)
	}
	if werr != nil {
		_ = os.Remove(cp)
		return "", werr
	}
	return cp, nil
}

// finishRecord applies this change's record once more and removes it: the change is over.
func finishRecord(owner string) {
	if owner == "" {
		return
	}
	// ★ U2: removed only once the SCM confirms what the record says; otherwise kept, and the keeper says so.
	verified, err := finishEnforce(owner)
	if !verified {
		if rec, rerr := readServicesRecord(); rerr == nil && rec.Owner == owner {
			recordHoldDecision(true, "keeper", "helpers-not-confirmed", fmt.Sprintf("the helper services could not be confirmed disabled and stopped as recorded (%v); the record is kept", err))
		}
	} else if rec, rerr := readServicesRecord(); rerr == nil && rec.Owner == owner {
		removeHoldFile(servicesBeforeName)
	}
	failclosedhold.ClearPinOwner(owner)
}

var finishEnforce = enforceRecordedHelpers

func steerDisabled() bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService("DsseSteer")
	if err != nil {
		return false
	}
	defer s.Close()
	cfg, err := s.Config()
	return err == nil && cfg.StartType == windows.SERVICE_DISABLED
}

// startKeeper starts the keeper from the release tool folder, detached, after showing that the folder and the
// tool are ones only an administrator could have placed. waitPID is an installer to wait for (0: none).
func startKeeper(waitPID int, owner string) error {
	tool := holdReleaseToolPath(escrowDir())
	if err := rollbackstore.VerifyStoreAndPackage(filepath.Dir(tool), tool); err != nil {
		return fmt.Errorf("the release tool cannot be shown to be an administrator's, so no keeper is started: %w", err)
	}
	// ★ TENTH REVIEW, P1-2: the keeper runs from a COPY of the tool made for it, never from the tool. A running
	// executable cannot be replaced, and the next version's installer replaces the tool (HoldFailClosed): a keeper
	// running as profileapply.exe made every following update stop and leave the old version. The copy gets the
	// tool's checks — a fresh, exclusively created name, claimed for Administrators, content and rights verified.
	keeper, err := keeperCopy(tool)
	if err != nil {
		return fmt.Errorf("no copy of the release tool for the keeper: %w", err)
	}
	cmd := exec.Command(keeper, "--keep-hold-until-steering", "--wait-pid", strconv.Itoa(waitPID), "--pin-owner", owner)
	// ★ F4 (2026-12-07): started from inside an installer's custom action, the keeper must outlive the installer.
	// Out of the installer's job where the job allows it; if it does not, started the ordinary way.
	cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS | windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := cmd.Start(); err != nil {
		cmd = exec.Command(keeper, "--keep-hold-until-steering", "--wait-pid", strconv.Itoa(waitPID), "--pin-owner", owner)
		cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
		if err := cmd.Start(); err != nil {
			return err
		}
	}
	_ = cmd.Process.Release()
	return nil
}

// --- the Start menu item ----------------------------------------------------------------------------------------

// releaseShortcutDACL: SYSTEM and Administrators may change the item; everybody else may only read it, so the
// target an administrator runs cannot be changed by anyone else.
const releaseShortcutDACL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"

// createReleaseShortcut puts the Start menu item that runs the release tool elevated. The item itself is
// protected like the tool, and it is marked "run as administrator", so starting it asks for elevation — a
// standard user gets a prompt for an administrator's credentials, never a lifted hold.
//
// ★ ITS TARGET IS cmd.exe, NOT THE TOOL (2026-12-07, the drill on this box). Pointing at the tool in the
// administrator-only folder, the item answered "you do not have the access needed": the shell resolves the
// target with the user's own token before it elevates, and that folder grants a standard user nothing. Widening
// the folder is not the answer, so the item starts the system's cmd.exe elevated, and the elevated cmd.exe runs
// the tool and waits for a key, so the administrator sees what it said.
// ★ TENTH REVIEW, P1-1: with /d. Without it the elevated cmd.exe first runs the AutoRun commands from the
// registry — HKCU's included, which the same account sets without elevation — so the administrator's consent
// would have run whatever had been put there, before the tool.
func createReleaseShortcut(tool string) error {
	lnk := releaseShortcutPath()
	script := `$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:DSSE_LNK);` +
		`$s.TargetPath=$env:DSSE_CMD;$s.Arguments=$env:DSSE_ARGS;` +
		`$s.Description='DSSE: lift the fail-closed hold (administrators only)';$s.Save()`
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	// Passed through the environment, not the command line: quotes in a -Command argument are re-escaped on the
	// way to PowerShell and the arguments came out empty.
	cmd.Env = append(os.Environ(), "DSSE_LNK="+lnk,
		"DSSE_CMD="+filepath.Join(os.Getenv("SystemRoot"), `System32\cmd.exe`),
		`DSSE_ARGS=/d /c ""`+tool+`" --release-fail-closed-hold & pause"`)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("create %s: %w: %s", lnk, err, strings.TrimSpace(string(out)))
	}
	b, err := os.ReadFile(lnk)
	if err != nil {
		return err
	}
	// SLDF_RUNAS_USER (0x2000) in the shell link header's LinkFlags (offset 0x14, little-endian).
	if len(b) < 0x18 {
		return fmt.Errorf("%s is too short to be a shell link", lnk)
	}
	b[0x15] |= 0x20
	if err := os.WriteFile(lnk, b, 0o644); err != nil {
		return err
	}
	if err := setProtectedFileDACL(lnk, releaseShortcutDACL); err != nil {
		return err
	}
	return claimForAdministrators(lnk)
}

// doDrillHold places the hold, its release tool and its Start menu item regardless of posture, for an
// administrator to practise the way back (and for the 2026-12-07 check that the way back works without a lab).
// It needs the same rights as any other change to WFP, and it only ever closes the endpoint.
func doDrillHold(installDir string) error {
	agent := filepath.Join(installDir, "dsse-steer.exe")
	if installDir == "" {
		agent = `C:\Program Files\DSSE\dsse-steer.exe`
	}
	tool, err := placeHoldReleaseTool()
	if err != nil {
		return err
	}
	if err := failclosedhold.Place(agent); err != nil {
		return err
	}
	if err := createReleaseShortcut(tool); err != nil {
		fmt.Printf("profileapply: the Start menu item could not be created (%v)\n", err)
	}
	recordHoldDecision(true, "drill", "kept", "an administrator placed the hold for a drill")
	fmt.Println("profileapply: DRILL hold placed; lift it from the Start menu item or with: " + holdReleaseCommand(tool))
	return nil
}

// releaseShortcutPath is where the Start menu item goes; a var so a test can make one somewhere disposable.
var releaseShortcutPath = failclosedhold.ReleaseShortcutPath
