//go:build windows

package failclosedhold

// lift_windows.go — the one decision to lift the hold after a version change, for every caller that may make it
// (the keeper, and the updater when it gives a change up before starting an installer).
//
// ★ TWELFTH REVIEW, T1 (2026-12-07). The updater's "no keeper could be prepared" path lifted the whole hold as soon as
// the driver said it was steering — without the checks a keeper makes: that no installer is running, and that a
// pin on the hold is this change's. A repair or update an administrator or MDM had started meanwhile would have
// lost its hold. Every lift now goes through LiftHeld, which the caller makes while holding Lock: no installer
// running, steering confirmed by a reading taken now, the pin readable and absent or this change's. Anything that
// cannot be established keeps the hold.
//
// The reads and the lift are variables so that tests decide on stand-ins and never touch this machine's WFP
// (T3).

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/datadir"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/rollbackstore"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/wfpstate"
	"golang.org/x/sys/windows"
)

var (
	readDriver       = wfpstate.Read
	installerRunning = InstallerRunning
	pinnedNow        = Pinned
	pinOwnerNow      = PinOwner
	releaseNow       = Release
)

// InstallerRunning reports whether a Windows Installer transaction is in progress (it holds Global\_MSIExecute).
// Only "not found" means none is; any other failure to ask is read as one running, so the hold is kept.
func InstallerRunning() bool {
	name, _ := windows.UTF16PtrFromString(`Global\_MSIExecute`)
	h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name)
	return InstallerRunningFrom(h, err)
}

// InstallerRunningFrom reads OpenMutex's answer as InstallerRunning does.
func InstallerRunningFrom(h windows.Handle, err error) bool {
	if err != nil {
		return !errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
	}
	windows.CloseHandle(h)
	return true
}

// SteeringBack says whether the callout driver confirms steering: a redirect armed, not observe-only, held by a
// running agent. Anything less is not.
func SteeringBack(r wfpstate.Reading) (bool, string) {
	switch {
	case !r.Present:
		return false, "no callout driver is loaded, so nothing is steering this endpoint"
	case !r.Known:
		return false, "the callout driver did not answer, so it cannot be confirmed that anything is steering this endpoint"
	case !r.State.Armed:
		return false, "the redirect is not armed, so nothing is steering this endpoint"
	case r.State.ObserveOnly:
		return false, "the redirect is observe-only, so connections are recorded but not steered"
	case !r.State.OwnerPresent:
		return false, "the redirect is armed but no agent holds it, so nothing receives the steered connections"
	default:
		return true, fmt.Sprintf("steering is back: the redirect is armed and the agent (pid %d) holds it", r.State.ProxyPID)
	}
}

// PinOwnerPath is the file naming the change that pinned the hold (written by profileapply for the updater).
func PinOwnerPath() string { return filepath.Join(datadir.Root(), "fail-closed-hold", "pin-owner") }

// PinOwner is the change that pinned the hold, or "" — also when the file cannot be shown to be an
// administrator's, which makes every keeper treat a pin as another change's and keep the hold.
func PinOwner() string {
	p := PinOwnerPath()
	if err := rollbackstore.VerifyStoreAndPackage(filepath.Dir(p), p); err != nil {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// PinOwnerState tells "no owner" (the file does not exist: known, "") from "an owner that cannot be read" (not
// known). An installer's after-failure step claims a pin only when its owner is known to be no one (U1).
func PinOwnerState() (owner string, known bool) {
	p := PinOwnerPath()
	if _, err := os.Lstat(p); err != nil {
		return "", errors.Is(err, fs.ErrNotExist)
	}
	if err := rollbackstore.VerifyStoreAndPackage(filepath.Dir(p), p); err != nil {
		return "", false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// ClearPinOwner removes the owner file if it names owner.
func ClearPinOwner(owner string) {
	if owner != "" && PinOwner() == owner {
		_ = os.Remove(PinOwnerPath())
	}
}

// LiftHeld lifts the hold for the change owner ("" for none) if, now, no installer is running, the driver confirms
// steering, and the pin is readable and either absent or this change's. The caller holds Lock. why says what was
// decided; err is a failure to lift once the lift was decided.
func LiftHeld(owner string) (lifted bool, why string, err error) {
	if installerRunning() {
		return false, "an installer is running (or it cannot be told whether one is)", nil
	}
	ok, why := SteeringBack(readDriver())
	if !ok {
		return false, why, nil
	}
	pinned, perr := pinnedNow()
	if perr != nil {
		return false, "the pin could not be read", nil
	}
	if pinned && (owner == "" || pinOwnerNow() != owner) {
		return false, "another change has pinned the hold", nil
	}
	if _, err := releaseNow(); err != nil {
		return false, why, err
	}
	ClearPinOwner(owner)
	return true, why, nil
}
