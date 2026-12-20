//go:build windows

// platform_windows.go — the five methods, and the source each one trusts.
package updateplatform

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/failclosedhold"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/rollbackstore"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/runstate"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/wfpstate"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/winbin"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// recoverTimeout bounds the disarm child. The updater is not inside an msiexec transaction the way the
// installer's custom actions are, but a disarm that never returns is worse here than there: Run is holding an
// endpoint at the point where it has decided to update and has not yet handed over, and the posture during
// that window is the whole reason disarming is deliberate.
const recoverTimeout = 90 * time.Second

// rearmTimeout bounds putting steering back. Shorter than recoverTimeout on purpose: this runs after a failed
// launch, when the endpoint is already unprotected, and a restoration that hangs is indistinguishable from one
// that failed — except that nobody is being told.
const rearmTimeout = 60 * time.Second

// systemBinary resolves an executable that ships WITH Windows, without consulting %PATH%.
//
// ★ THIS IS A MEASURED FAILURE, not a precaution. win-dev-1's journal, 2026-08-11T21:45:52Z, recorded
// exec.LookPath("msiexec.exe") returning "executable file not found in %PATH%" inside the running updater —
// and because the sequencing takes steering DOWN before the installer on a fail-open endpoint, the box was
// left unsteered and the Rearm behind it failed too. One unresolvable string decided whether this endpoint was
// protected. See package winbin for the whole finding; it is shared because the steering agent resolves sc,
// netsh and powershell the same way, on the paths that stop services and change the firewall.
func systemBinary(name string) (string, error) { return winbin.System(name) }

// Platform implements agentupdate.Platform for a Windows endpoint.
type Platform struct {
	// SteerExe is the agent binary, used ONLY to perform the disarm (never to ask a version — that would be
	// the on-disk answer to a question about running code). Empty means "beside this executable".
	SteerExe string
	// FailOpen is the endpoint's install-time posture, the same choice the driver's owner-handle uses.
	FailOpen bool
	// Store is where restore material lives. Nil means the production default.
	Store *rollbackstore.Store
	// Publisher is who this endpoint requires to have BUILT a package, asked immediately before msiexec is
	// launched as SYSTEM. The zero value means no requirement, which installs nothing (since 0.5.2) — see
	// RequirementMissingNote.
	Publisher PublisherRequirement

	// armedBeforeDisarm is what the driver reported at the moment Disarm ran, and it exists so that Rearm can
	// judge a RESTORATION against what was actually taken down.
	//
	// ★ MEASURED ON win-dev-1, 2026-08-12. The disarm and the rearm read the same absence and reasoned in
	// opposite directions: confirmDisarmed treats "no control device" as a definite, safe answer — no driver,
	// therefore no redirect, therefore nothing to take down — while Rearm required `Present && Known && Armed`
	// before it would call the restoration done. On a box with no WFP driver loaded the first ALWAYS succeeds
	// and the second can NEVER succeed.
	//
	// What that produced, from this box's own records: the update journal at 06:45:52 carried "★ steering could
	// NOT be restored afterwards ... this endpoint is NOT steering", and the agent log shows DsseSteer starting
	// two seconds later and standing aside because the device is not enrolled. Everything worked as designed and
	// the endpoint was told it had lost a protection it never had — the sentence Run escalates hardest on, and
	// the one that says "needs a person now".
	//
	// Restoring means putting back what was there. Asserting an armed redirect on a box that had none is
	// asserting something that was never true, and an alarm that fires on a healthy stand-aside box is how
	// people learn to ignore the one that matters.
	armedBeforeDisarm bool
	// preDisarmKnown distinguishes a confirmed unarmed device from an unreadable driver. Only the former
	// can be restored by a service restart without checking that the driver armed again.
	preDisarmKnown bool
	// disarmObserved distinguishes "the disarm looked and found nothing armed" from "no disarm has run in this
	// process", so a Rearm reached without one keeps the strict assertion. The safe default is the strict one.
	disarmObserved bool
}

// Ensure the interface is satisfied at compile time rather than at the first update on a real box.
var _ agentupdate.Platform = (*Platform)(nil)

func (p *Platform) store() *rollbackstore.Store {
	if p.Store != nil {
		return p.Store
	}
	return rollbackstore.New(rollbackstore.DefaultRoot())
}

// RunningVersion is the version the LIVE agent recorded, paired with the SCM's view of that service.
//
// It is a single call into runstate because the rule — a value counts only alongside an independent liveness
// signal — belongs there, next to the writer, and not restated here. This method deliberately has no fallback
// to the on-disk binary: a fallback would answer on exactly the boxes where the two differ, which are the
// boxes the distinction exists for.
// RequiredPublisher is who this endpoint requires to have built a package. Tick asks it before an attempt begins,
// so a device that names no publisher says why it does not update instead of failing an attempt.
func (p *Platform) RequiredPublisher() PublisherRequirement { return p.Publisher }

func (p *Platform) RunningVersion() (string, error) {
	return runstate.Resolve(runstate.Read(), runstate.Live())
}

// Conditions reports what this device can observe about itself.
//
// The idle answer does NOT come from GetLastInputInfo, which cannot work here: it reports input for the
// calling session and this runs in session 0, so it would say "idle forever" no matter who is typing. It comes
// from the terminal-services API, which answers about a session from outside it. See session_windows.go.
//
// ★ What that produces on a real box, measured rather than assumed (win-dev-1): the LOCK state reads
// correctly, and LastInputTime comes back ZERO for the console session — the documented "not maintained on
// every configuration" case. So IdleKnown is still false there, and a plan carrying RequireIdleMinutes is
// still unsatisfiable, while the machine can say perfectly well whether anyone is at it. That is why InUse is
// reported alongside: the predicate is measurable where the duration is not.
func (p *Platform) Conditions(now time.Time) agentupdate.DeviceConditions {
	c := agentupdate.DeviceConditions{LocalNow: now}
	// One reading answers both: two enumerations would describe two different moments, and a session that
	// locks between them would produce a pair that never existed together.
	idle, idleKnown, inUse, inUseKnown := observeDevice()
	if idleKnown {
		c.IdleFor = idle
		c.IdleKnown = true
	}
	if inUseKnown {
		c.InUse = inUse
		c.InUseKnown = true
	}
	if onAC, known := onACPower(); known {
		c.OnACPower = onAC
		c.PowerKnown = true
	}
	return c
}

// CaptureRestoreMaterial secures what a rollback would need: the installer package for the version currently
// running.
//
// An error here stops the update, and the common error is not a fault. A box installed before the installer
// began stashing has nothing to roll back to, and refusing is the designed answer — an update that cannot be
// undone is the same as having no rollback. The message says which version was looked for, because the
// operator's next question is always that.
func (p *Platform) CaptureRestoreMaterial(m agentupdate.Manifest) ([]string, error) {
	running, err := p.RunningVersion()
	if err != nil {
		return nil, fmt.Errorf("cannot secure restore material without knowing what is running: %w", err)
	}
	pkg, err := p.store().Lookup(running)
	if err != nil {
		if errors.Is(err, rollbackstore.ErrNoMaterial) {
			return nil, fmt.Errorf("%w — this device holds no installer package for the version it is running "+
				"(%s), so an update to %s could not be undone. It will keep refusing until an install leaves one "+
				"behind", err, running, m.Version)
		}
		return nil, err
	}
	return []string{pkg}, nil
}

// DisarmBeforeUpdate reports whether this endpoint's posture permits taking steering down first.
//
// False on a fail-closed endpoint: disarming there would break the posture the operator chose, so such a box
// takes the outage risk during the install window instead. That trade is stated, not hidden.
func (p *Platform) DisarmBeforeUpdate() bool { return p.FailOpen }

// Disarm takes steering down and CONFIRMS it.
//
// Performed by running the agent binary, which is the precedent the watchdog already set for a second process
// needing the network back: the IOCTL that clears the redirect is issued by dsse-steer and nothing else, and
// duplicating that here would be a second implementation of the one operation whose failure is a black hole.
// The recover-keep-services flag is the same one the MSI uses — this must undo the network mutations without
// touching service lifecycle, which the installer owns.
//
// The exit code is NOT the verdict. A clear that returns success while the driver is still redirecting is
// precisely the failure this confirmation exists for, so the driver is asked afterwards and its answer
// decides. An unreadable driver is a refusal, not a pass: Run must not hand an installer a box whose redirect
// might still be armed.
func (p *Platform) Disarm() error {
	// BEFORE anything is cleared: what Rearm will have to put back. See armedBeforeDisarm.
	p.noteArmedBeforeDisarm()
	exe, err := p.steerExe()
	if err != nil {
		return err
	}
	// ★ SEVENTH REVIEW (2026-12-07): the hold first. Disarm clears the redirect before the installer runs, and the
	// installer's own hold (HoldFailClosed) comes later, inside msiexec — for an update, between the two a
	// fail-closed endpoint was open; for a rollback to a stored package that predates the hold (0.5.0), nothing
	// would hold it at all. On a fail-closed endpoint this version's installed profileapply places the hold (and
	// its release tool) here; if it cannot, nothing is cleared and the update or rollback does not start.
	if err := holdBeforeDisarm(filepath.Join(filepath.Dir(exe), "profileapply.exe"), filepath.Dir(exe), ""); err != nil {
		return fmt.Errorf("the fail-closed hold could not be placed, so steering was NOT taken down (nothing was "+
			"cleared): %w", err)
	}
	cmd := exec.Command(exe, "--mode", "recover", "--recover-keep-services")
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s to disarm: %w", filepath.Base(exe), err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case runErr := <-done:
		// Recorded and deliberately not returned on its own: the driver's answer below is what decides.
		if runErr != nil {
			runErr = fmt.Errorf("recover exited with %w", runErr)
		}
		return p.confirmDisarmed(runErr)
	case <-time.After(recoverTimeout):
		_ = cmd.Process.Kill()
		// ★ ASK THE DRIVER, BECAUSE THE HELPER MAY HAVE FINISHED THE WORK BEFORE IT HUNG (2026-08-13,
		// twenty-eighth review). This returned "the redirect state is unknown" without ever looking, and the
		// caller reads a Disarm error as "steering was never taken down" — so it skips Rearm entirely
		// (`if !disarmed || launched { return }`). A recover that cleared the kernel redirect and THEN hung
		// left the box unsteered on its native network, with a refusal that says the opposite of what happened,
		// and three of those poison the target version as well.
		//
		// confirmDisarmed reads the driver. If the redirect is gone, this WAS a disarm and the caller must
		// restore it; if it is still there, the old answer stands and nothing was touched.
		return p.confirmDisarmed(fmt.Errorf("recover did not finish within %s", recoverTimeout))
	}
}

// noteArmedBeforeDisarm records what the driver reported BEFORE the redirect was cleared, for Rearm.
//
// Read at the top of Disarm rather than derived afterwards: after the clear, every box looks like a box that
// was never armed, which is exactly the question being asked.
func (p *Platform) noteArmedBeforeDisarm() {
	r := wfpstate.Read()
	p.disarmObserved = true
	p.preDisarmKnown = r.Known
	p.armedBeforeDisarm = r.Present && r.Known && r.State.Armed
}

// restorationIsTheServiceComingBack reports whether Rearm is done once DsseSteer is running again, because the
// disarm looked first and found nothing armed to put back.
//
// Its own function so the rule can be stated once and tested without a driver: the two facts it reads are set
// by a single call at the top of Disarm, and everything about being wrong here is asymmetric. Answering true
// when something WAS armed would report a restored endpoint that is unprotected — so an unobserved disarm
// keeps the strict path, which is the only default that fails in the survivable direction.
func (p *Platform) restorationIsTheServiceComingBack() bool {
	return serviceStartProvesRestoration(p.disarmObserved, p.preDisarmKnown, p.armedBeforeDisarm)
}

// confirmDisarmed asks the driver whether the redirect is actually gone.
func (p *Platform) confirmDisarmed(runErr error) error {
	r := wfpstate.Read()
	if !r.Present {
		// No control device means no loaded driver and therefore no redirect. A definite answer, and the safe
		// one: a driver with no filters passes traffic rather than black-holing it.
		return nil
	}
	var readErr error
	if !r.Known {
		readErr = errors.New("the driver is loaded but would not report its state")
	}
	v := wfpstate.VerifyDisarmed(r.State, readErr)
	if v.Verified {
		return nil
	}
	if runErr != nil {
		return fmt.Errorf("disarm not verified: %s (%w)", v.Reason, runErr)
	}
	return fmt.Errorf("disarm not verified: %s", v.Reason)
}

// Execute launches the installer DETACHED and returns immediately.
//
// It must not wait. The package it starts replaces dsse-steer.exe and may replace this updater's own binary,
// so anything that waits is waiting to be killed — and a Wait that dies with the process would be reported as
// a failed install of an update that in fact succeeded.
//
// Release() rather than a discarded handle: without it the child is a zombie until this process exits, and
// this process is a long-running service.
func (p *Platform) Execute(m agentupdate.Manifest) error {
	// Re-verified here, not merely checked for existence: staging and execution are separated by the whole
	// maintenance window by design, and a present, non-empty file at a predictable path is not evidence that it
	// is still the package that was verified. See VerifyStaged.
	staged, err := VerifyStaged(m)
	if err != nil {
		return err
	}

	// ★ WHO BUILT THESE BYTES, asked after VerifyStaged has proved they are the bytes the manifest named and
	// immediately before SYSTEM is handed them. Those are different questions and only this one survives a
	// compromised manifest signer, which can name the digest of anything it likes. See publisher.go.
	//
	// The note is discarded here and printed by --status and at service start instead: this package is a
	// library, and writing to stdout from inside an install path is how a message ends up somewhere nobody
	// looks — the documented history of the "no update-signing key is pinned" warning.
	if _, perr := VerifyPublisher(staged, p.Publisher); perr != nil {
		// Nothing has been placed or launched yet; a device that names no publisher is not a failure of the
		// version (Tick says so before an attempt begins, and this is the last line behind it).
		if errors.Is(perr, ErrPublisherNotNamed) {
			return markIfNothingLeft(fmt.Errorf("refusing to install %s: %w", m.Version, perr))
		}
		return fmt.Errorf("refusing to install %s: %w", m.Version, perr)
	}

	msiexec, err := systemBinary("msiexec.exe")
	if err != nil {
		return err
	}
	// ★ /norestart, BECAUSE /qn LETS msiexec DECIDE (2026-08-13, twenty-ninth review). Under a quiet install
	// the file-in-use handler can conclude a reboot is needed and take it — immediately, with no prompt, on a
	// machine somebody is working on. Worse for this product specifically: a reboot landing inside the
	// disarm→execute window makes the NEXT pass find an interrupted attempt and raise an alarm about a restart
	// the updater itself caused. A reboot is an operator's decision; the exit code says one is pending and
	// that is the honest place for it.
	// The new package places the hold itself (HoldFailClosed), and it is placed here as well so the update is
	// covered from the moment the updater commits to it, on every posture path (see ExecuteRollback).
	unlock, token, err := p.holdBeforeInstaller()
	if err != nil {
		// Marked agentupdate.NothingChanged inside holdBeforeInstaller, which reads it before anything is lifted.
		return fmt.Errorf("refusing to install %s: %w", m.Version, err)
	}
	defer unlock()
	// ★ FOURTEENTH REVIEW, R14-9: a hold placed by this attempt is a change the user felt, even once lifted below.
	placedHold := holdLeftBehind()
	// ★ ELEVENTH REVIEW, S4: the keeper's copy is made and verified BEFORE the installer runs, so the release
	// tool is never running while the installer may be replacing it; the copy is started once the PID is known.
	keeper, kerr := prepareHoldKeeper()
	if kerr != nil {
		refusal := refuseWithoutKeeper(kerr, fmt.Sprintf("install %s", m.Version), token)
		if placedHold {
			return refusal
		}
		return markIfNothingLeft(refusal)
	}
	cmd := exec.Command(msiexec, "/i", staged, "/qn", "/norestart")
	// A detached process group, so the installer is not taken down with the updater it is about to replace.
	cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
	if err := cmd.Start(); err != nil {
		// ★ TENTH REVIEW, P2-9: the pinned hold is in place and no installer will run; this change's keeper lifts it
		// once steering is confirmed (the running agent was never stopped).
		if kerr := startPreparedKeeper(keeper, 0, token); kerr != nil {
			recordKeeperFailure(kerr)
		}
		return fmt.Errorf("launch installer for %s: %w", m.Version, err)
	}
	if kerr := startPreparedKeeper(keeper, cmd.Process.Pid, token); kerr != nil {
		recordKeeperFailure(kerr)
	}
	_ = cmd.Process.Release()
	return nil
}

// Rearm puts steering back after an install that never happened, and CONFIRMS it.
//
// ★ WHY A SERVICE RESTART AND NOT AN "ARM" COMMAND. There is no `--mode arm`: the agent applies the redirect
// when it starts, and `--mode recover --recover-keep-services` deliberately clears the kernel policy while
// leaving the service running. That combination is what makes the disarm safe (the agent stays alive to be
// asked questions) and it is exactly what makes restoring it impossible from outside — the running process
// still believes it is armed, so nothing re-applies. Restarting the service is the one path that ends with the
// driver holding a policy the agent knows about.
//
// The exit code is NOT the verdict, the same rule as the disarm: the driver is asked afterwards, and an
// unreadable driver is a failure rather than a pass. A caller that is told "restored" while the redirect is
// absent is worse off than one told nothing.
//
// ★ UNVERIFIED ON HARDWARE. Written from the macOS session; no Windows box has run it. The failure it guards
// against — a fail-open endpoint left unprotected after a failed launch — is real either way, so shipping the
// guard unexercised is better than shipping the gap, and the handoff says exactly this.
func (p *Platform) Rearm() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open the service manager to restore steering: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(runstate.ServiceName)
	if err != nil {
		return fmt.Errorf("open %s to restore steering: %w", runstate.ServiceName, err)
	}
	defer s.Close()

	// Stop, wait for it to actually stop, then start. A start issued while the previous instance is still
	// shutting down is refused, and a "restore" that returned that error would leave the box unprotected with a
	// message about service state.
	// ★ THE ERROR IS COMPARED AS A CODE, NOT AS ENGLISH (2026-08-13, twenty-eighth review). This matched
	// "has not been started", which is the message an ENGLISH Windows returns. FormatMessage localises it, so
	// on the Japanese Windows this fleet actually runs the match failed, Rearm returned before reaching
	// Start(), and the recovery path built to restore steering left it down. A recovery routine that works
	// only in one locale is a recovery routine for one locale.
	if st, serr := s.Control(svc.Stop); serr != nil && !errors.Is(serr, windows.ERROR_SERVICE_NOT_ACTIVE) {
		_ = st
		return fmt.Errorf("stop %s to restore steering: %w", runstate.ServiceName, serr)
	}
	deadline := time.Now().Add(rearmTimeout)
	for {
		st, qerr := s.Query()
		if qerr != nil {
			return fmt.Errorf("query %s while restoring steering: %w", runstate.ServiceName, qerr)
		}
		if st.State == svc.Stopped {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not stop within %s, so steering could not be restored", runstate.ServiceName, rearmTimeout)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if serr := s.Start(); serr != nil {
		return fmt.Errorf("start %s to restore steering: %w", runstate.ServiceName, serr)
	}

	// ★ RESTORING MEANS PUTTING BACK WHAT WAS THERE, and on this box that was nothing. The disarm found no
	// armed redirect — an unenrolled device whose agent deliberately stands aside, a box with no WFP driver
	// loaded, an endpoint in observe mode — so the service being up again IS the restoration, and demanding an
	// armed redirect would demand a state that never existed. See armedBeforeDisarm for what this cost when it
	// was absolute: a healthy stand-aside box was told it had lost a protection it never had, in the sentence
	// Run escalates hardest on.
	//
	// The service was started above and that call's failure is already returned; there is nothing further to
	// confirm here that would not be confirming the agent's own posture decision, which is not this method's to
	// second-guess.
	if p.restorationIsTheServiceComingBack() {
		return nil
	}

	// Otherwise: something WAS armed, this took it down, and only the driver can say it is back. Confirm
	// against the DRIVER, not against the service being "running" — the process can be up while the policy is
	// not yet applied, and the whole point of this method is the state of the redirect. Also the path taken
	// when no disarm was observed in this process, which is the safe default.
	// ★ THE CONFIRMATION GETS ITS OWN CLOCK (2026-08-13, twenty-ninth review). It shared the deadline with the
	// stop-wait above, so a service that took 55 of the 60 seconds to stop left 5 for the driver to come back —
	// and a healthy box that arms in 6 recorded the loudest message this file has, "this endpoint is NOT
	// steering", three of which poison a target version that was never at fault. The two waits are different
	// questions and the second one starts when it starts.
	confirmDeadline := time.Now().Add(rearmTimeout)
	for {
		r := wfpstate.Read()
		if r.Present && r.Known && r.State.Armed {
			return nil
		}
		if time.Now().After(confirmDeadline) {
			return fmt.Errorf("%s was restarted but the driver does not report an armed redirect within %s; "+
				"this endpoint is NOT steering", runstate.ServiceName, rearmTimeout)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// RestoreMaterialFor is the read half of the same store: the package this box holds for one specific version.
// The error names what IS held, because that is the operator's next question and only SYSTEM can list the
// directory to answer it.
//
// ★ A DEVICE THAT NAMES NO USABLE PUBLISHER HOLDS NO RESTORE MATERIAL (0.5.2). This is the one judgement --status,
// a dry run and a real rollback all ask, and the shared rollback records its refusal of the version being left
// before it launches anything. Asked only at launch, the refusal came after that record (and, on a fail-open
// endpoint, after steering was taken down and put back), for a package that was never going to be installed.
// The signature is still checked against the publisher immediately before msiexec (ExecuteRollback).
func (p *Platform) RestoreMaterialFor(version string) (string, error) {
	if nerr := p.Publisher.NotNamedRefusal(); nerr != nil {
		return "", nerr
	}
	pkg, err := p.store().Lookup(version)
	if err == nil {
		if cerr := p.checkRestorePackage(pkg, version); cerr != nil {
			return "", cerr
		}
		return pkg, nil
	}
	if !errors.Is(err, rollbackstore.ErrNoMaterial) {
		return "", err
	}
	held, lerr := p.store().List()
	switch {
	case lerr != nil:
		return "", fmt.Errorf("%w — and %s could not be listed (%v)", err, p.store().Root(), lerr)
	case len(held) == 0:
		return "", fmt.Errorf("%w — this box holds NO installer packages at all (%s is empty). Nothing can be rolled "+
			"back to until an install leaves one behind", err, p.store().Root())
	}
	names := make([]string, 0, len(held))
	for _, e := range held {
		names = append(names, e.Version)
	}
	return "", fmt.Errorf("%w — this box holds packages for: %s", err, strings.Join(names, ", "))
}

// checkRestorePackage is the read-only judgement of whether the stored package for toVersion can be installed
// now: it admits a declared rollback, it is a real file, the store and the package are material only an
// administrator could have placed, and it was signed by the publisher this device requires.
//
// ★ ONE JUDGEMENT FOR --status, A DRY RUN AND A REAL ROLLBACK (0.5.2 R7-5). The signature used to be checked only
// at launch, after the shared rollback had recorded the version being left as refused (and, on a fail-open
// endpoint, taken steering down): a stored MSI signed with a certificate the device no longer accepts showed
// "would install" in --status, rehearsed as would_roll_back, and then left a refusal behind for a rollback that
// never ran. Asked from RestoreMaterialFor, it stops all three before anything is written; asked again from
// ExecuteRollback, it still catches a package changed in between.
func (p *Platform) checkRestorePackage(pkg, toVersion string) error {
	ok, merr := p.store().AcceptsRollbackIntent(toVersion)
	if merr != nil {
		return fmt.Errorf("cannot establish whether the stored package for %s admits a declared rollback: %w",
			toVersion, merr)
	}
	if !ok {
		return fmt.Errorf("the package stored for %s predates the rollback mechanism: it is an MSI whose "+
			"MajorUpgrade refuses every downgrade unconditionally, so launching it would fail in seconds while "+
			"the journal said a rollback was running on a box nothing had touched. The package IS here (%s) and "+
			"is not damaged — it simply cannot be installed over a newer build. The first version this box can "+
			"roll back TO is the first one installed from a package carrying %s=1 (marker: %s)",
			toVersion, pkg, RollbackProperty, rollbackstore.IntentMarkerPath(pkg))
	}
	st, err := os.Stat(pkg)
	if err != nil {
		return fmt.Errorf("the stored package for %s cannot be read: %w", toVersion, err)
	}
	if st.Size() == 0 {
		return fmt.Errorf("the stored package for %s is empty (%s) — a torn copy is not restore material", toVersion, pkg)
	}
	// ★★ ASKED ON THE WAY BACK TOO, which is not obvious and is the same call macOS made (thirtieth review
	// #19). This package is not being fetched from anywhere — it is the one an installer stored on this disk,
	// under a SYSTEM-only directory — so its DIGEST is deliberately not re-checked here: there may be no
	// manifest left for a version the fleet has withdrawn. But "where did it come from" and "who built it" are
	// separate questions, and the second is answerable offline from the bytes themselves.
	//
	// The cost is real and is accepted: if the operator changes the requirement to something the stored package
	// does not satisfy, the recovery path refuses at the moment it is needed. That is the correct direction —
	// a stored MSI that no longer matches what this device will accept as SYSTEM is not restore material — and
	// it is why --status prints this verdict for every stored package, so the answer is known before the
	// incident rather than during it.
	// ★★★ AND THE DIRECTORY'S CLAIM IS CHECKED, NOT ASSUMED. The comment
	// above declines to re-check the digest ON THE GROUNDS that this package sits "under a SYSTEM-only
	// directory". Measured on win-dev-1, %ProgramData%\DSSE\rollback granted BUILTIN\Users Read AND Write —
	// so the premise was false and the conclusion was being applied anyway, on the path that hands msiexec
	// bytes to install as SYSTEM.
	//
	// VerifyPublisher below is NOT a substitute: it asks who built the package, not who could have written it
	// here, and before 0.5.2 it returned nil when the device named no --update-publisher. So the store and the
	// package are verified here, immediately before the launch — owner, protection, every ACE, the package's own ACL, and neither
	// being a reparse point — and an answer that cannot be established refuses rather than proceeds.
	if verr := rollbackstore.VerifyStoreAndPackage(p.store().Root(), pkg); verr != nil {
		return fmt.Errorf("refusing to roll back to %s: the stored package cannot be shown to be material only "+
			"an administrator could have placed (%w). Treat it as unusable and re-fetch the version from a "+
			"verified source rather than installing it as SYSTEM", toVersion, verr)
	}
	if _, perr := VerifyPublisher(pkg, p.Publisher); perr != nil {
		return fmt.Errorf("refusing to roll back to %s: %w", toVersion, perr)
	}
	return nil
}

// RollbackProperty is what the MSI must look at to tell a deliberate downgrade from an accidental one. Public
// (uppercase, no underscore) so msiexec passes it through to the install session.
//
// Aliased rather than re-declared: rollbackstore names it too (its marker text refers to it) and the WiX launch
// condition is pinned against THAT constant. Three spellings of one string is how a launch condition quietly
// stops matching, so there is one and the other two point at it.
const RollbackProperty = rollbackstore.RollbackIntentProperty

// ★ THE GUARD MOVED FROM A GLOBAL CONSTANT TO THE STORED PACKAGE, and the reason is a correction.
//
// This was `const msiHonoursRollbackProperty = false` — a declaration about "the installer this Go code is
// paired with", to be flipped in the same commit as the WiX change. DsseAgent.wxs now carries the launch
// condition (`NOT WIX_DOWNGRADE_DETECTED OR DSSEROLLBACK = "1"`), so the flip is due. But a constant is the
// wrong shape for the fact, and this is the fact:
//
//   A rollback installs the STORED, OLDER package over the current one. The launch condition that runs is the
//   one inside THAT package — not the one in the MSI currently installed, and not the one in the source tree
//   this binary was built from.
//
// So the question is never "does this build's WiX honour the property", it is "does the specific package on
// this disk honour it" — and on any box that has been through more than one release the answer differs per
// stored version. A constant compiled into the updater would answer for all of them at once, and would answer
// TRUE for exactly the packages stashed before the mechanism existed, which is the bootstrap case it was
// supposed to protect.
//
// The marker beside the stored package (rollbackstore.MarkAcceptsRollbackIntent, written by the profileapply
// that ships INSIDE a package carrying the condition) answers per package, from evidence. Same purpose as the
// macOS `<pkg>.accepts-rollback-intent` marker, and same reason: refuse before launching anything, so the
// operator hears it while asking rather than from a journal that says a rollback is running on a machine
// nothing has touched.

// ExecuteRollback installs a package this box already holds, declaring the downgrade deliberate.
func (p *Platform) ExecuteRollback(pkg, toVersion string) error {
	// ★ THE SAME READ-ONLY JUDGEMENT AS RestoreMaterialFor, ASKED AGAIN (0.5.2 R7-5). RestoreMaterialFor asks it
	// before the shared rollback records anything; this asks it immediately before msiexec, because the package
	// on disk can change in between.
	if cerr := p.checkRestorePackage(pkg, toVersion); cerr != nil {
		if errors.Is(cerr, ErrPublisherNotNamed) {
			return markIfNothingLeft(cerr)
		}
		return cerr
	}
	msiexec, err := systemBinary("msiexec.exe")
	if err != nil {
		return err
	}
	// ★ NINTH REVIEW, P1 (2026-12-07). The hold has to be in place before the stored package runs, and it is placed
	// HERE, not only in Disarm: Disarm runs only on a fail-open endpoint (DisarmBeforeUpdate), so on exactly the
	// endpoints the hold exists for, a rollback to a package that predates it (0.5.0) went ahead with none — the
	// old package's removal of this version stopped the agent, and nothing held the endpoint until 0.5.0 armed.
	// profileapply decides (fail-open: nothing placed); if it cannot place it, the rollback does not start.
	unlock, token, err := p.holdBeforeInstaller()
	if err != nil {
		return fmt.Errorf("refusing to roll back to %s: %w", toVersion, err)
	}
	defer unlock()
	keeper, kerr := prepareHoldKeeper()
	if kerr != nil {
		return refuseWithoutKeeper(kerr, fmt.Sprintf("roll back to %s", toVersion), token)
	}
	// Same rule on the way back: a rollback is already an incident, and rebooting a machine in the middle of
	// one without asking is not part of the recovery.
	cmd := exec.Command(msiexec, rollbackInstallerArgs(pkg)...)
	cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
	if err := cmd.Start(); err != nil {
		if kerr := startPreparedKeeper(keeper, 0, token); kerr != nil {
			recordKeeperFailure(kerr)
		}
		return fmt.Errorf("launch the installer for %s: %w", toVersion, err)
	}
	// L4 (2026-12-07): the stored package's own after-failure step may predate the pin this version's rollback
	// places, so the keeper waits for this installer and lifts pin and hold only once steering is confirmed.
	if kerr := startPreparedKeeper(keeper, cmd.Process.Pid, token); kerr != nil {
		recordKeeperFailure(kerr)
	}
	_ = cmd.Process.Release()
	return nil
}

// rollbackInstallerArgs is the msiexec command line for a rollback to a stored package.
//
// ★ L3 (2026-12-07, the 2753 first recorded on 2026-12-05). REINSTALLMODE=amus: the stored package is OLDER
// than what is installed, and under the default mode Windows Installer does not overwrite a file with a newer
// version — so profileapply.exe of the version being left stayed, the older package's deferred actions that
// run "the installed profileapply.exe" found it "not marked for installation", and the rollback failed with
// error 2753 every time (reproduced on this box with 0.5.1 -> 0.5.0; with "a" it installs, exit 0).
func rollbackInstallerArgs(pkg string) []string {
	return []string{"/i", pkg, "/qn", "/norestart", RollbackProperty + "=1", "REINSTALLMODE=amus"}
}

// holdReleaseTool is where the installer keeps the release tool (the same signed profileapply).
func holdReleaseTool() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "DSSE", "fail-closed-hold", "profileapply.exe")
}

// prepareHoldKeeper asks the release tool for a keeper copy (--prepare-keeper) and verifies it, before any
// installer runs (S4). "" means no hold has ever been placed on this endpoint (no release tool). Only a tool that
// is not there counts as that; any other failure to read it is an error (S3).
var prepareHoldKeeper = func() (string, error) {
	tool := holdReleaseTool()
	if _, err := os.Stat(tool); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("the release tool cannot be read: %w", err)
	}
	dir := filepath.Dir(tool)
	if err := rollbackstore.VerifyStoreAndPackage(dir, tool); err != nil {
		return "", fmt.Errorf("the release tool cannot be shown to be an administrator's: %w", err)
	}
	out, err := exec.Command(tool, "--prepare-keeper").Output()
	if err != nil {
		return "", fmt.Errorf("prepare the keeper: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	keeper := strings.TrimSpace(lines[len(lines)-1])
	if !strings.EqualFold(filepath.Dir(keeper), dir) || !strings.HasPrefix(strings.ToLower(filepath.Base(keeper)), "keeper-") ||
		!strings.EqualFold(filepath.Ext(keeper), ".exe") {
		return "", fmt.Errorf("the keeper copy %q is not one the release tool makes", keeper)
	}
	if err := rollbackstore.VerifyStoreAndPackage(dir, keeper); err != nil {
		return "", fmt.Errorf("the keeper copy cannot be shown to be an administrator's: %w", err)
	}
	return keeper, nil
}

// startPreparedKeeper starts the prepared copy as this change's keeper, for the installer it launched (0: none),
// out of the updater's job where that is allowed.
var startPreparedKeeper = func(keeper string, installerPID int, owner string) error {
	if keeper == "" {
		return nil
	}
	args := []string{"--keep-hold-until-steering", "--wait-pid", strconv.Itoa(installerPID), "--pin-owner", owner}
	k := exec.Command(keeper, args...)
	k.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS | windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := k.Start(); err != nil {
		k = exec.Command(keeper, args...)
		k.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
		if err := k.Start(); err != nil {
			return fmt.Errorf("start the keeper %s: %w", keeper, err)
		}
	}
	_ = k.Process.Release()
	return nil
}

// refuseWithoutKeeper is the answer when no keeper can be prepared, before any installer runs: nothing is
// launched. The pinned hold this change placed is lifted here, under the lock still held, only if the driver
// confirms the running agent is steering (it has not been stopped); otherwise it stays, and that is recorded.
func refuseWithoutKeeper(cause error, what, token string) error {
	// ★ TWELFTH REVIEW, T1: the same decision a keeper makes (failclosedhold.LiftHeld), with the lock this caller
	// holds — so an installer an administrator or MDM started meanwhile, or a pin that is not this change's, keeps
	// the hold.
	lifted, why, err := liftHeld(token)
	if err == nil && lifted {
		return fmt.Errorf("refusing to %s: no keeper could be prepared (%v); nothing was launched and the hold was lifted (%s)", what, cause, why)
	}
	recordKeeperFailure(cause)
	return fmt.Errorf("refusing to %s: no keeper could be prepared (%v); nothing was launched and the hold stays (%s)", what, cause, why)
}

// markIfNothingLeft marks a refusal from before the installer launched as one that changed nothing on this
// endpoint (agentupdate.NothingChanged), so it is retried on the next pass instead of counting towards poisoning
// the version. Only when the driver reads back no fail-closed hold and no pin: a hold left in place is a change
// the user feels, and an unreadable answer keeps the ordinary count.
func markIfNothingLeft(err error) error {
	if err == nil {
		return nil
	}
	if holdLeftBehind() {
		return err
	}
	return agentupdate.NothingChanged(err)
}

// holdPresent and holdPinned read the hold; vars so tests decide on a stand-in.
var (
	holdPresent = failclosedhold.Present
	holdPinned  = failclosedhold.Pinned
)

// liftHeld is failclosedhold.LiftHeld; a var so tests decide on a stand-in and never lift this machine's hold (T3).
var liftHeld = failclosedhold.LiftHeld

// recordKeeperFailure tells an administrator, in the Application event log, that no keeper could be started: the
// hold stays until they lift it.
var recordKeeperFailure = func(err error) {
	_ = eventlog.InstallAsEventCreate("DSSE", eventlog.Info|eventlog.Warning|eventlog.Error)
	if l, oerr := eventlog.Open("DSSE"); oerr == nil {
		_ = l.Warning(1002, "DSSE fail-closed hold: kept — no keeper could be started for this change ("+err.Error()+
			"). This computer refuses network connections until an administrator lifts the hold from the Start menu "+
			"item, or with --release-fail-closed-hold from %ProgramData%\\DSSE\\fail-closed-hold\\profileapply.exe")
		_ = l.Close()
	}
}

// holdBeforeInstaller takes the machine-wide hold lock and places the fail-closed hold PINNED for this change (on
// a fail-closed endpoint), owned by a fresh token. The caller launches the installer and starts this change's
// keeper with the token, and only then releases the lock (F2, 2026-12-07): so no keeper of an earlier change
// can lift this hold in the seconds before Windows Installer takes its own mutex, and no arming agent can lift
// it because it is pinned.
//
// ★ 0.5.2 H8 (sixteenth review, P2). Every failure before holdBeforeDisarm is called — the agent binary not found,
// the hold lock not free in time (another change's keeper holds it while its installer runs), no randomness for
// the token — happens before this attempt has touched anything, so it is marked agentupdate.NothingChanged and
// retried on the next pass. Without the mark, a fail-closed endpoint that kept steering throughout used up the
// default three attempts on a lock that was merely busy, and a sound version was taken out of automatic update.
// An attempt that reached the placement is decided below, as before.
func (p *Platform) holdBeforeInstaller() (unlock func(), token string, err error) {
	exe, err := p.steerExe()
	if err != nil {
		return nil, "", agentupdate.NothingChanged(err)
	}
	unlock, err = holdLock(2 * time.Minute)
	if err != nil {
		return nil, "", agentupdate.NothingChanged(fmt.Errorf("the fail-closed hold lock: %w", err))
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		unlock()
		return nil, "", agentupdate.NothingChanged(err)
	}
	token = hex.EncodeToString(b[:])
	if err := holdBeforeDisarm(filepath.Join(filepath.Dir(exe), "profileapply.exe"), filepath.Dir(exe), token); err != nil {
		// ★ FOURTEENTH REVIEW, R14-9: whether this attempt changed the endpoint is read HERE, before anything is
		// lifted — a hold that was placed and then lifted still cut the user's connections, and is counted. A hold
		// left behind is handed to the shared decision under the lock this caller holds (it lifts only an unpinned
		// hold, or none, once steering is confirmed and no installer runs; never another change's pin).
		left := holdLeftBehind()
		failure := fmt.Errorf("the fail-closed hold could not be placed before the installer: %w", err)
		if left {
			if lifted, why, lerr := liftHeld(""); lerr == nil && lifted {
				failure = fmt.Errorf("%w; the hold it left was lifted (%s)", failure, why)
			} else {
				failure = fmt.Errorf("%w; the hold it left stays (%s)", failure, why)
			}
		}
		unlock()
		if !left {
			failure = agentupdate.NothingChanged(failure)
		}
		return nil, "", failure
	}
	return unlock, token, nil
}

// holdLeftBehind says whether a fail-closed hold or pin is in place, or cannot be read (read as in place).
func holdLeftBehind() bool {
	n, _, perr := holdPresent()
	pinned, pinErr := holdPinned()
	return perr != nil || pinErr != nil || n != 0 || pinned
}

// holdLock is failclosedhold.Lock; a var so the tests can watch the order.
var holdLock = failclosedhold.Lock

// holdBeforeDisarm runs `profileapply --hold-fail-closed`, which places the hold on a fail-closed endpoint and
// does nothing on a fail-open one (failclosedhold.Decide). A var so the tests can see it is called first.
var holdBeforeDisarm = func(profileapply, installDir, owner string) error {
	args := []string{"--hold-fail-closed", "--install-dir", installDir}
	if owner != "" {
		args = append(args, "--pin-owner", owner)
	}
	out, err := exec.Command(profileapply, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s --hold-fail-closed: %w: %s", filepath.Base(profileapply), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// steerExe resolves the agent binary: the configured path, or the one beside this executable.
func (p *Platform) steerExe() (string, error) {
	if p.SteerExe != "" {
		if _, err := os.Stat(p.SteerExe); err != nil {
			return "", fmt.Errorf("configured agent binary %s: %w", p.SteerExe, err)
		}
		return p.SteerExe, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate this executable: %w", err)
	}
	cand := filepath.Join(filepath.Dir(self), "dsse-steer.exe")
	if _, err := os.Stat(cand); err != nil {
		return "", fmt.Errorf("agent binary %s: %w", cand, err)
	}
	return cand, nil
}

// --- power ------------------------------------------------------------------------------------------------

// systemPowerStatus mirrors SYSTEM_POWER_STATUS.
type systemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

var (
	kernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procGetSystemPowerStat = kernel32.NewProc("GetSystemPowerStatus")
)

// onACPower reports (onAC, known). Unlike idle, this IS readable from session 0.
//
// ACLineStatus 255 means the API itself does not know — a desktop with no battery subsystem reports 1, so 255
// is a genuine unknown and is passed through as one. The gate refuses to update on an unknown power state for
// the same reason it refuses on unknown idle, so inventing "probably plugged in" here would defeat a check
// somebody deliberately turned on.
func onACPower() (bool, bool) {
	var s systemPowerStatus
	r, _, _ := procGetSystemPowerStat.Call(uintptr(unsafe.Pointer(&s)))
	if r == 0 {
		return false, false
	}
	switch s.ACLineStatus {
	case 0:
		return false, true
	case 1:
		return true, true
	default:
		return false, false
	}
}
