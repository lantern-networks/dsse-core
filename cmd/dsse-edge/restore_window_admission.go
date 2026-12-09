package main

import (
	"crypto/x509"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/lantern-networks/dsse-core/enroll"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// restore_window_admission.go — after a restore, a device certificate issued in the window the restored
// deployment does not remember is admitted only with the key its enrolment recorded.
//
// ★★★ THE DOOR ADMITTED ON THE NAME (2026-12-05, restore walk on a three-region lab). A device enrolled after the
// backup was taken held a certificate the restored deployment never issued. The restored ledger still had its
// name — removed before the backup, so it was refused as removed — and seven seconds after an administrator
// permitted the name to enrol again, that certificate was admitted as it was, with no enrolment at all. The doors
// asked whether the NAME was enrolled and enabled and whether the deployment's device authority had signed the
// certificate; both were true of a certificate this deployment had no record of issuing.
//
// The restored deployment knows when its backup was taken and when it came back. A certificate issued between the
// two is one it cannot vouch for unless its key is the one the enrolment in force recorded
// (enrolledinventory.Entry.DeviceKeySHA256): a renewal keeps the key and is admitted; an enrolment made in the
// window issued a new key and is refused until the device enrols again. Outside any window nothing changes — an
// Edge hears of an enrolment a poll after it happens, and refusing a key it has not heard of yet would refuse
// every device in the seconds after it enrols (the shape ledger.go's RemovedAt records).
//
// A device enrolled before keys were recorded has none: in a window it is refused, and installed again.

// restoreWindow is one restore: from when its backup was taken to when the restored deployment served again.
type restoreWindow struct {
	From  time.Time `json:"from"`
	Until time.Time `json:"until"`
}

// restoreWindowBefore is how far before the backup a window starts. A certificate is dated a minute before it is
// issued (deviceca.Signer.Sign), so one issued a moment after the backup carries a time a moment before it. A
// certificate issued before the backup and dated inside this margin is in the backup with its key, and admitted.
const restoreWindowBefore = 2 * time.Minute

// restoreWindowsFor is the windows of the completed restores the control plane hands every Edge.
func restoreWindowsFor(records []deploymentRestoreRecord) []restoreWindow {
	out := []restoreWindow{}
	for _, r := range records {
		if r.CompletedAt == nil || r.BackupTakenAt.IsZero() {
			continue
		}
		out = append(out, restoreWindow{From: r.BackupTakenAt.UTC().Add(-restoreWindowBefore), Until: r.CompletedAt.UTC()})
	}
	return out
}

// completedRestoreWindows is restoreWindowsFor of the database's restores, kept beside completedRestores on a
// control plane.
var completedRestoreWindows atomic.Pointer[[]restoreWindow]

func completedRestoreWindowsNow() []restoreWindow {
	if w := completedRestoreWindows.Load(); w != nil {
		return *w
	}
	return nil
}

// restoreWindowsHeld is what this Edge was last handed with its material: every window it applies at the doors.
var restoreWindowsHeld atomic.Pointer[[]restoreWindow]

func holdRestoreWindows(windows []restoreWindow) {
	kept := append([]restoreWindow(nil), windows...)
	restoreWindowsHeld.Store(&kept)
}

// refusedForARestoreWindow says why a device certificate is refused at a door after a restore, or "" when it is
// not. identity is the name the certificate carries, already admitted by the ledger.
func refusedForARestoreWindow(leaf *x509.Certificate, identity string, ledger *enrolledinventory.Ledger) string {
	held := restoreWindowsHeld.Load()
	if leaf == nil || held == nil || len(*held) == 0 {
		return ""
	}
	issued := leaf.NotBefore
	for _, w := range *held {
		if issued.Before(w.From) || !issued.Before(w.Until) {
			continue
		}
		recorded := ""
		if ledger != nil {
			recorded, _ = ledger.DeviceKeyOf(identity)
		}
		presented := enroll.DeviceKeySHA256(leaf)
		if recorded != "" && recorded == presented {
			return ""
		}
		why := "its key is not the one its enrolment recorded"
		if recorded == "" {
			why = "no key was recorded for its enrolment"
		}
		return fmt.Sprintf("the certificate was issued at %s, between the backup this deployment was restored from "+
			"(%s) and the restore (%s), and %s — this deployment cannot vouch for it; install the device again",
			issued.UTC().Format(time.RFC3339), w.From.Add(restoreWindowBefore).UTC().Format(time.RFC3339),
			w.Until.UTC().Format(time.RFC3339), why)
	}
	return ""
}

// refuseAtTheDoorForARestoreWindow is the check both doors run: refused, logged under the door's name, and recorded
// for the administrator (refused_at_the_door.go).
func refuseAtTheDoorForARestoreWindow(door string, leaf *x509.Certificate, chains [][]*x509.Certificate,
	identity string, ledger *enrolledinventory.Ledger) error {
	why := refusedForARestoreWindow(leaf, identity, ledger)
	if why == "" {
		return nil
	}
	log.Printf("%s_denied reason=issued_in_a_restore_window identity=%q — %s", door, identity, why)
	refusedAtTheDoor.observe(identity, leaf, chains, time.Now())
	return fmt.Errorf("%s: identity %q: %s", door, identity, why)
}
