//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/failclosedhold"
)

// ★ 0.5.2 H14 (2026-12-10, seen on the final 0.5.1 walk). The uninstall records the services' start types before it
// disables them (holdInstallerServices → recordServiceStartTypes, L2 2026-12-07), so that a removal which fails and
// rolls back can put them back. A removal that SUCCEEDED left that record behind in
// %ProgramData%\DSSE\fail-closed-hold\services-before.json, and a later install could read it as the state to put
// back for a change it has nothing to do with.
//
// doForgetUninstallRecord removes it. The package runs it as a COMMIT action (ForgetUninstallRecord), which Windows
// Installer runs only once the removal has succeeded — a removal that fails rolls back without it, and the record
// stays for the rollback that needs it. Only a record bound to no change is removed: a record an updater change
// wrote (Owner set) is finished by that change's keeper once the service manager confirms it (U2).
func doForgetUninstallRecord() error {
	path := filepath.Join(holdToolDir(), servicesBeforeName)
	if _, err := os.Lstat(path); err == nil {
		if rec, err := readServicesRecord(); err == nil && rec.Owner != "" {
			fmt.Println("profileapply: the services record belongs to an update in progress; its keeper finishes it, and the updater's files are left for it")
			return nil
		}
		removeHoldFile(servicesBeforeName)
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("the services record %s could not be removed", path)
		}
	}
	return removeUpdaterLeftovers()
}

// ★ 0.5.2 A10 (2026-12-19). After a removal that succeeded, %ProgramData%\DSSE still held the updater's files
// (update\update.lock, update\journal.json, update\reports\…) and the release tool folder (fail-closed-hold\ with
// its profileapply.exe, keeper copies, decisions.log and hold.lock) — on every walk. Nothing reads them once the
// agent is gone, and a reinstall starts a new journal.
//
// removeUpdaterLeftovers removes them, from the same COMMIT action (so only after a removal that succeeded, and never
// while an upgrade removes the old version). It leaves:
//   - everything when a change the updater started is still in progress (a pin owner in the release tool folder):
//     its keeper runs from that folder and finishes the change;
//   - the release tool folder while the fail-closed hold is still in place: it holds the tool that lifts it;
//   - update\plan.json, the local fallback plan, which an administrator places (configuration, like the profile);
//   - what names the deployment (enroll\, install-profile.json, profile_signing_key.txt, …): see
//     what_uninstall_leaves.go.
//
// It returns an error naming what could not be removed (a keeper still running, say); the action ignores the
// result and the verifier's -AfterUninstall reports what is left.
func removeUpdaterLeftovers() error {
	hold := holdToolDir()
	if _, err := os.Lstat(filepath.Join(hold, pinOwnerName)); err == nil {
		fmt.Println("profileapply: a change the updater started is still in progress (pin-owner); its keeper and the updater's files are left for it")
		return nil
	}
	var errs []error
	if inPlace, err := holdStillInPlace(); err != nil || inPlace {
		fmt.Printf("profileapply: the release tool folder %s is kept: the fail-closed hold is still in place, or it could not be read (%v)\n", hold, err)
	} else if err := removeTree(hold); err != nil {
		errs = append(errs, err)
	}
	upd := filepath.Join(escrowDir(), "update")
	if entries, err := os.ReadDir(upd); err == nil {
		for _, e := range entries {
			if strings.EqualFold(e.Name(), localPlanName) {
				continue
			}
			if err := removeTree(filepath.Join(upd, e.Name())); err != nil {
				errs = append(errs, err)
			}
		}
		_ = os.Remove(upd) // only when nothing is kept in it
	}
	_ = os.Remove(escrowDir()) // only when nothing at all is left
	if err := errors.Join(errs...); err != nil {
		fmt.Fprintln(os.Stderr, "profileapply: ★ some of the updater's files could not be removed:", err)
		return err
	}
	fmt.Println("profileapply: the updater's files and the release tool folder are removed")
	return nil
}

// localPlanName is the updater's local fallback plan (an administrator's file), kept by the uninstall.
const localPlanName = "plan.json"

// holdStillInPlace reports whether any of the fail-closed hold is in place. A variable for the tests.
var holdStillInPlace = func() (bool, error) {
	filters, subLayer, err := failclosedhold.Present()
	return filters > 0 || subLayer, err
}

// removeTree removes path and what is under it. A link (a junction or a symbolic link) is removed itself and never
// followed (os.RemoveAll). Absent is not an error.
func removeTree(path string) error {
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}
