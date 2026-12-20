//go:build windows

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/configstore"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/datadir"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/failclosedhold"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/rollbackstore"
	"github.com/lantern-networks/dsse-core/durablefile"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// doHoldFailClosed places the fail-closed hold before a version change takes the running agent down.
//
// ★ MEASURED, 2026-12-05 (sa.lab051, 0.5.0 -> 0.5.1 by `msiexec /i … /qn`). The upgrade's StopServices
// stopped DsseSteer cleanly, a clean stop clears the redirect, and PrepareDriverReplacement /
// InstallWfpDriver then unloaded the driver itself. For about 100 seconds, until the new agent armed, a
// fail-closed endpoint sent everything straight out: www.google.com answered with Google's own certificate.
// The organization had chosen "no traffic while the agent cannot steer it", and the installer was the thing
// that broke the promise.
//
// The hold (package failclosedhold) does not depend on the agent or the driver, so it outlasts both. It is
// placed here, by the NEW package, before RemoveExistingProducts takes the old version down; the new agent
// lifts it when its redirect is armed. Placing it is checked: an upgrade that cannot keep a fail-closed
// endpoint closed stops, and the version already installed stays.
func doHoldFailClosed(installDir string) error {
	_, err := holdFailClosed(installDir, false)
	return err
}

// doHoldFailClosedFor is --hold-fail-closed. With an owner (the updater, which holds failclosedhold.Lock while
// it places the hold, starts the installer and starts that change's keeper) the hold is placed PINNED and the
// owner recorded, so that no keeper of another change and no arming agent can lift it before this change's
// keeper does (F2, 2026-12-07).
//
// ★ FOURTEENTH REVIEW, R14-9: the owner is recorded only once the pinned hold is actually in place, and a change
// that stops before that removes the records it wrote itself — and only those. The owner used to be written
// first: in the sa.lab051 walk (2026-12-08) the release tool could not be placed, the change stopped, and the
// owner file stayed behind, naming a change that had pinned nothing. A later installer's rollback pins the hold
// without an owner and claims it as its own only when there is none (claimAfterFailedChange), so that stale file
// would have made it read its own pin as another change's. The updater holds the hold lock through all of this,
// so nothing can claim the pin in the moment between placing it and naming its owner.
func doHoldFailClosedFor(installDir, owner string) error {
	if owner == "" {
		return doHoldFailClosed(installDir)
	}
	// T2: the services as they are now, bound to this change, before any installer touches them.
	recorded := forChangeRecordServices(true, owner)
	// ★ THIRTEENTH REVIEW, U2: with services to put back, this change needs a keeper whether or not a hold is
	// placed — a fail-open endpoint has no hold, and a package that predates the record (0.5.0) recreates its
	// helpers as automatic and starts them. The keeper is a copy of the release tool, so the tool is placed (in the
	// SYSTEM and Administrators folder; no hold, no Start menu item). No tool, no change.
	if recorded {
		if _, err := forChangePlaceTool(); err != nil {
			forChangeForget(owner)
			return fmt.Errorf("could not place the release tool that puts this change's services back, so the version "+
				"change is stopped here: %w", err)
		}
	}
	placed, err := forChangeHold(installDir, true)
	if err != nil {
		forChangeForget(owner)
		return err
	}
	if !placed {
		// Fail-open, or never steered: no pin, so no owner to record. The keeper works from the services record.
		return nil
	}
	if err := pinOwnerWrite(owner); err != nil {
		// A pin nobody owns must not be left behind by this change: unpinned, the hold is one the shared decision
		// (failclosedhold.LiftHeld) lifts once steering is confirmed — the updater asks it to, under the same lock.
		_, uerr := forChangeUnpin()
		return fmt.Errorf("record the owner of the pinned hold: %w (unpin: %v)", err, uerr)
	}
	return nil
}

// forgetChange removes the records a change wrote for itself before it stopped: its services record, and the pin
// owner if it names this change. A record bound to another change is not touched.
func forgetChange(owner string) {
	if owner == "" {
		return
	}
	if rec, err := readServicesRecord(); err == nil && rec.Owner == owner {
		removeHoldFile(servicesBeforeName)
	}
	failclosedhold.ClearPinOwner(owner)
}

var (
	forChangeRecordServices = recordServicesFor
	forChangePlaceTool      = placeHoldReleaseTool
	forChangeHold           = holdFailClosed
	forChangeForget         = forgetChange
	forChangeUnpin          = failclosedhold.Unpin
)

// holdFailClosed places the hold; pinned (a rollback) adds the installer's pin, so the agent will not lift it
// until the installer's after-failure step unpins it. placed says whether a hold was put in place (false when
// the posture does not call for one).
func holdFailClosed(installDir string, pinned bool) (placed bool, err error) {
	known, failOpen := installedPosture()
	hold, why := failclosedhold.Decide(everSteered(), known, failOpen)
	if !hold {
		fmt.Println("profileapply: fail-closed hold not placed — " + why)
		return false, nil
	}
	agent := filepath.Join(installDir, "dsse-steer.exe")
	if installDir == "" {
		exe, err := os.Executable()
		if err != nil {
			return false, err
		}
		agent = filepath.Join(filepath.Dir(exe), "dsse-steer.exe")
	}
	// The release tool first: if this change fails and the version that comes back predates the hold, it is the
	// only thing on this endpoint that can lift it (after_failed_change.go). No tool, no change.
	tool, err := placeHoldReleaseTool()
	if err != nil {
		return false, fmt.Errorf("could not place the fail-closed hold's release tool, so the version change is stopped "+
			"here: %w", err)
	}
	fmt.Println("profileapply: fail-closed hold release tool in place — an administrator lifts the hold with: " + holdReleaseCommand(tool))
	place := failclosedhold.Place
	if pinned {
		place = failclosedhold.PlacePinned
	}
	if err := place(agent); err != nil {
		return false, fmt.Errorf("could not place the fail-closed hold, so the version change is stopped here "+
			"rather than leave this endpoint open while it runs: %w", err)
	}
	// L1 (2026-12-07): where an administrator finds the way out, should it be needed. Not having it does not stop
	// the change — the release tool and its command are in place either way.
	if err := createReleaseShortcut(tool); err != nil {
		fmt.Printf("profileapply: ★ the Start menu item for lifting the hold could not be created (%v); the command is: %s\n", err, holdReleaseCommand(tool))
	}
	fmt.Printf("profileapply: fail-closed hold PLACED — %s. Lifted by the new agent once its redirect is "+
		"armed (or when this change fails or is cancelled, by uninstall, or by dsse-steer --mode recover). Exception: %s\n", why, agent)
	return true, nil
}

// doReleaseFailClosedHold lifts the hold: the installer, when a version change ends in error or is cancelled
// (OnExit, after any rollback), because the version that comes back may be one that does not know the hold
// exists and so would never lift it; and the uninstall.
func doReleaseFailClosedHold(when string) error {
	found, err := failclosedhold.Release()
	if err != nil {
		return fmt.Errorf("could not lift the fail-closed hold %s: %w", when, err)
	}
	if found {
		fmt.Println("profileapply: fail-closed hold lifted " + when)
	} else {
		fmt.Println("profileapply: no fail-closed hold present " + when)
	}
	return nil
}

// doReleaseAppBlocks lifts every withdrawn-exclusion block (failclosedhold.AppBlocker): the uninstall, because no
// agent is left to lift one.
func doReleaseAppBlocks(when string) error {
	paths, err := failclosedhold.ReleaseAppBlocks()
	if err != nil {
		return fmt.Errorf("could not lift the withdrawn-exclusion blocks %s: %w", when, err)
	}
	if len(paths) > 0 {
		fmt.Printf("profileapply: %d withdrawn-exclusion block(s) lifted %s\n", len(paths), when)
	} else {
		fmt.Println("profileapply: no withdrawn-exclusion block present " + when)
	}
	return nil
}

// doAfterFailedChange decides the hold's fate when a version change ends in error or is cancelled (the
// package's OnExit actions, after any rollback has put the previous version back).
//
// ★ MEASURED 2026-12-05: the updater's rollback 0.5.92 -> 0.5.91 failed (1603) and the restored 0.5.92 was
// left with its services disabled (HoldFailedInstall). Lifting the hold unconditionally then let everything
// out uninspected: a fail-closed box opened by a failed update.
// ★ FIFTH REVIEW, P1-4 (2026-12-07): the version that came back was then asked whether it knew the hold, and
// no answer lifted it — 0.5.0, a missing executable and a failed query alike, with the services still stopped.
// Now only a confirmed redirect lifts it (liftAfterFailedChange); otherwise it stays until the agent arms, an
// administrator runs the release tool, `dsse-steer --mode recover` is run by a version that knows the hold, or
// the product is uninstalled.
func doAfterFailedChange(installDir, removing string) error {
	n, _, perr := afterHoldPresent()
	pinned, pinErr := afterHoldPinned()
	if perr == nil && pinErr == nil && n == 0 && !pinned {
		fmt.Println("profileapply: the version change failed; no fail-closed hold is in place")
		return nil
	}
	// ★ THIRTEENTH REVIEW, U1: this step never lifts the hold and never removes a pin itself. It runs inside an
	// installer that knows no change's owner: lifting here could take the hold from under a change the updater is
	// making (a cancelled repair while the updater prepares a rollback). It hands the hold to a keeper, which lifts
	// it through the one shared decision (failclosedhold.LiftHeld) once no installer runs, steering is confirmed
	// and the pin is its own. A pin whose owner is another change, or cannot be read, is left to that change.
	owner, mine, why := claimAfterFailedChange()
	if !mine {
		recordHoldDecision(true, "after-failed-change", "kept", why)
		return nil
	}
	// ★ TENTH REVIEW, P2-5: a failed REMOVAL leaves the services stopped and disabled until an administrator
	// tries again (uninstall.go) — it is not a failed change of version, and nothing is restarted. A keeper is
	// started only when the agent was never stopped, so that steering it confirms is the one still running.
	if strings.EqualFold(strings.TrimSpace(removing), "ALL") {
		if afterSteerDisabled() {
			recordHoldDecision(true, "after-failed-removal", "services-left-stopped", "the removal failed; the services stay stopped and the hold stays until an administrator retries it")
			return nil
		}
	} else if ok, err := afterRestoreServices(); err != nil || !ok {
		// ★ L2 (2026-12-07): the rollback left the restored version's services disabled; put them back and start
		// DsseSteer. The hold stays until the keeper confirms steering.
		recordHoldDecision(true, "after-failed-change", "services-not-restarted", fmt.Sprintf("%v", err))
	} else {
		recordHoldDecision(false, "after-failed-change", "services-restarted", "the restored version's services were put back and DsseSteer was started")
	}
	if err := afterStartKeeper(0, owner); err != nil {
		recordHoldDecision(true, "after-failed-change", "no-keeper", err.Error())
	}
	return nil
}

// claimAfterFailedChange decides, under the hold lock, whose the hold is. A hold without a pin is handed to a
// keeper with no owner (LiftHeld lifts it only while it stays unpinned). A pin with no owner is this installer's
// own (its rollback placed it): it is claimed with a fresh owner for this step's keeper. A pin owned by another
// change, or whose owner or state cannot be read, is not this step's.
func claimAfterFailedChange() (owner string, mine bool, why string) {
	unlock, err := afterHoldLock(30 * time.Second)
	if err != nil {
		return "", false, "the hold lock could not be taken, so whose the hold is cannot be told; it stays"
	}
	defer unlock()
	pinned, err := afterHoldPinned()
	if err != nil {
		return "", false, "the pin could not be read; the hold stays"
	}
	if !pinned {
		return "", true, ""
	}
	cur, known := afterPinOwnerState()
	switch {
	case !known:
		return "", false, "the owner of the pin cannot be read; the hold stays"
	case cur != "":
		return "", false, "another change (the updater) has pinned the hold; its keeper decides"
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", false, "no owner could be made for this installer's pin; the hold stays"
	}
	owner = hex.EncodeToString(b[:])
	if err := pinOwnerWrite(owner); err != nil {
		return "", false, "the owner of this installer's pin could not be recorded; the hold stays"
	}
	return owner, true, ""
}

// The after-failure step's reads and actions, as variables so that tests decide on stand-ins and never touch
// this machine's WFP, services or files.
var (
	afterHoldPresent     = failclosedhold.Present
	afterHoldPinned      = failclosedhold.Pinned
	afterHoldLock        = failclosedhold.Lock
	afterPinOwnerState   = failclosedhold.PinOwnerState
	afterSteerDisabled   = steerDisabled
	afterRestoreServices = restoreServicesAndStart
	afterStartKeeper     = startKeeper
)

// placeHoldReleaseTool copies this signed profileapply to %ProgramData%\DSSE\fail-closed-hold, outside the
// product folder a rollback restores, in a folder only SYSTEM and Administrators can touch.
//
// ★ SEVENTH REVIEW, P2 (2026-12-07). An existing folder used to be accepted and given a new DACL. A folder a
// standard user created first — on an old or never-installed machine — is OWNED by that user, and an owner can
// rewrite the DACL afterwards whatever it says, then replace the file an administrator will run elevated. The
// digest check at copy time says nothing about later. So the folder is now held to the rollback store's rule
// (rollbackstore.VerifyStoreAndPackage): it and every ancestor are not reparse points; it is owned by SYSTEM or
// Administrators; its DACL is protected and grants write to nobody else; no ancestor lets anyone else replace
// it; and the tool is a plain file directly inside it with the same guarantees. A folder that is not there yet
// is created owned by Administrators with that DACL from the start. Anything that cannot be shown refuses, and
// the version change does not start.
func placeHoldReleaseTool() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate this executable: %w", err)
	}
	tool := holdReleaseToolPath(escrowDir())
	dir := filepath.Dir(tool)
	if err := ensureReleaseToolDir(dir); err != nil {
		return "", err
	}
	if err := rollbackstore.VerifyStoreAndPackage(dir, ""); err != nil {
		return "", fmt.Errorf("refusing to keep the release tool in %s: %w", dir, err)
	}
	src, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	// ★ NINTH REVIEW, P2 (2026-12-07). The copy used to go to a FIXED name (profileapply.exe.new) that a
	// leftover file — with its own write grant — could already hold, and the rights were checked only after the
	// rename, so a refused copy was left at the very path the administrator is told to run. Now the copy is
	// created EXCLUSIVELY under a fresh name, its content, owner and rights are verified while it is still the
	// temporary, and only a verified file is renamed into place. Anything that fails is removed.
	// durable-write: staged — the temporary file is given an ACL for SYSTEM and Administrators only and is
	// verified (owner, rights, content) before it is put in place; durablefile.Write can only set a mode.
	f, err := os.CreateTemp(dir, "profileapply-*.new")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	_, werr := f.Write(src)
	if werr == nil {
		werr = f.Sync() // on the disk before it is put in place
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmp)
		}
	}()
	if werr != nil {
		return "", werr
	}
	if err := claimForAdministrators(tmp); err != nil {
		return "", err
	}
	written, err := os.ReadFile(tmp)
	if err != nil || sha256.Sum256(written) != sha256.Sum256(src) {
		return "", fmt.Errorf("the copy at %s does not match %s (%v)", tmp, self, err)
	}
	if err := rollbackstore.VerifyStoreAndPackage(dir, tmp); err != nil {
		return "", fmt.Errorf("the copy at %s cannot be shown to be one only an administrator could replace, "+
			"so it is not put in place: %w", tmp, err)
	}
	if err := durablefile.Replace(tmp, tool); err != nil {
		return "", err
	}
	keep = true
	if err := rollbackstore.VerifyStoreAndPackage(dir, tool); err != nil {
		_ = os.Remove(tool)
		return "", fmt.Errorf("the release tool at %s cannot be shown to be one only an administrator could "+
			"replace, so it was removed: %w", tool, err)
	}
	return tool, nil
}

// releaseToolDirSDDL is the rollback store's descriptor: owned by Administrators, protected, SYSTEM and
// Administrators only.
const releaseToolDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// ensureReleaseToolDir creates dir with releaseToolDirSDDL if it is not there. An existing one is left exactly
// as it is — re-permissioning it would hide who owns it — and is judged by the verification that follows.
func ensureReleaseToolDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%s exists and is not a folder", dir)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	// The data root it lives in is created the one hardened way (datadir.Ensure) when it is not there yet — a
	// machine whose DSSE folder was retired, as the 2026-12-07 drill found.
	if filepath.Clean(filepath.Dir(dir)) == filepath.Clean(datadir.Root()) {
		if _, err := datadir.Ensure(); err != nil {
			return err
		}
	}
	sd, err := windows.SecurityDescriptorFromString(releaseToolDirSDDL)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, &sa); err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return nil
}

// claimForAdministrators makes Administrators the owner of a file this process wrote. The creator owns a new
// file, and an owner can re-permission it; an elevated administrator's own account is not "Administrators".
func claimForAdministrators(path string) error {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
}

// doFailClosedHoldStatus prints how much of the hold is in place, for verify-windows-install.ps1.
func doFailClosedHoldStatus() error {
	n, sub, err := failclosedhold.Present()
	if err != nil {
		return err
	}
	pinned, _ := failclosedhold.Pinned()
	fmt.Printf("fail_closed_hold filters=%d/%d sublayer=%t pinned=%t\n", n, len(failclosedhold.Filters()), sub, pinned)
	return nil
}

// everSteered is false only when this endpoint holds no enrolled device identity AND its agent is not running —
// the one state in which nothing is redirected or blocked and nothing would ever arm to lift a hold
// (failclosedhold.Decide). Any sign of an identity, or a running agent, counts as steered: a hold that was
// not needed costs a minute of network; a missing one leaves a fail-closed endpoint open.
func everSteered() bool {
	dir := enrolmentDir()
	for _, name := range []string{"device.crt", "device.key.dpapi", "enrolled.json", "device_identity_pointer.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	running, known := serviceRunning("DsseSteer")
	if !known || running {
		return true
	}
	fmt.Println("profileapply: no enrolled device identity in " + dir + " and DsseSteer is not running")
	return false
}

// serviceRunning reports whether a service is running; known is false when it could not be asked.
func serviceRunning(name string) (running, known bool) {
	m, err := mgr.Connect()
	if err != nil {
		return false, false
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		// Not installed is an answer: it is not running.
		return false, true
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return false, false
	}
	return st.State != svc.Stopped, true
}

// installedPosture reads the posture of the profile in force, verified the way the agent verifies it. known
// is false when it cannot be read; failclosedhold.Decide treats that as fail-closed, loudly.
func installedPosture() (known, failOpen bool) {
	pin := trustAnchorPin
	if pin == "" {
		resolved, from, err := resolveConfigVerifier("DsseSteer")
		if err != nil || resolved == "" {
			fmt.Printf("profileapply: no config verifier to read the posture with (%v)\n", err)
			return false, false
		}
		pin = resolved
		fmt.Println("profileapply: reading the posture verified against the config key " + from + " names (" + short(pin) + ")")
	}
	be, err := configstore.ProductionRegistryBackend()
	if err != nil {
		fmt.Printf("profileapply: config store unreadable (%v)\n", err)
		return false, false
	}
	prof, _, err := configstore.Load(be, pin)
	if err != nil {
		fmt.Printf("profileapply: no verified profile to read the posture from (%v)\n", err)
		return false, false
	}
	return true, prof.FailOpenEnabled()
}
