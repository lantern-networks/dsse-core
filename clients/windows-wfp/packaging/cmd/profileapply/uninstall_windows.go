//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/configstore"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func runInstalledHelper(dir, name string, args ...string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("installed helper directory must be absolute")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, name), args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// Disable before stopping, including watchdog/updater, so another service or a
// reboot cannot restart a partially removed deployment. A rollback action runs
// this again AFTER MSI has restored its service rows. Missing services are the
// ordinary retry case; access denial is never treated as absence.
func holdInstallerServices() error {
	// L2 (2026-12-07): what the services were, so a rollback that ends with the hold kept can put them back.
	recordServiceStartTypes(false)
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	var steps []cleanupStep
	for _, name := range []string{"DsseUpdater", "DsseWatchdog", "DsseSteer"} {
		steps = append(steps, cleanupStep{name, func() error { return disableAndStop(m, name) }})
	}
	return runCleanup(steps...)
}

func disableAndStop(m *mgr.Mgr, name string) error {
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	cfg.StartType = windows.SERVICE_DISABLED
	// Still try stopping if changing the start type failed, but keep both errors.
	return runCleanup(cleanupStep{"disable", func() error {
		if err := s.UpdateConfig(cfg); err != nil {
			return err
		}
		actual, err := s.Config()
		if err != nil {
			return err
		}
		if actual.StartType != windows.SERVICE_DISABLED {
			return fmt.Errorf("service is not disabled after configuration update")
		}
		return nil
	}},
		cleanupStep{"confirm stopped", func() error {
			deadline := time.Now().Add(2 * time.Minute)
			for {
				st, err := s.Query()
				if err != nil {
					return err
				}
				if st.State == svc.Stopped {
					return nil
				}
				if st.State != svc.StopPending {
					if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
						return err
					}
				}
				if time.Now().After(deadline) {
					return fmt.Errorf("timeout waiting for observed stopped state")
				}
				time.Sleep(100 * time.Millisecond)
			}
		}})
}

func doUninstallMachine(dir string) error {
	if err := doUninstallMachineState(dir); err != nil {
		return err
	}
	// And the logs of replaced versions kept through upgrades (logs_kept_through_an_upgrade.go), as the current
	// logs go with the product. Logs left behind are not worth failing a completed removal over.
	if err := removeLogsKeptThroughUpgrades(logsKeptDir()); err != nil {
		fmt.Fprintf(os.Stderr, "profileapply: the logs kept through upgrades could not all be removed from %s: %v\n", logsKeptDir(), err)
	}
	return nil
}

func doUninstallMachineState(dir string) error {
	return uninstallMachine(machineStateSteps(dir))
}

// machineStateSteps is everything this product keeps on a machine outside what Windows Installer tracks. An
// uninstall removes it; so does the rollback of a first install that failed.
func machineStateSteps(dir string) uninstallSteps {
	return uninstallSteps{
		stop: holdInstallerServices,
		recover: func() error {
			if err := runInstalledHelper(dir, "dsse-steer.exe", "--mode", "recover", "--recover-keep-services"); err != nil {
				return err
			}
			// The recover above takes the DNS backup's lock beside the executable. It runs after Windows Installer
			// has decided which files to remove, so a lock it created is not on that list: removed here, or
			// C:\Program Files\DSSE is left behind holding it (12-18).
			removeDNSBackupLock(dir)
			// The fail-closed hold is the one network change no agent will be left to lift once the product is
			// gone, and the recover above deliberately leaves it (--recover-keep-services). A removal that kept it
			// would leave a machine that reaches nothing but loopback with nothing installed to explain why.
			if err := doReleaseFailClosedHold("by the uninstall"); err != nil {
				return err
			}
			// So are the withdrawn-exclusion blocks (R4-1), which a fail-closed agent leaves when it dies.
			return doReleaseAppBlocks("by the uninstall")
		},
		anchors: func() error { return doRemoveEverythingProvisioningTrusted(escrowDir()) },
		profile: clearConfigStoreIfPresent,
		verifier: func() error {
			if err := clearAdoptedVerifier(); err != nil {
				return err
			}
			return removeEmptyProductKey()
		},
		driver:        func() error { return runInstalledHelper(dir, "driversvc.exe", "--uninstall", "--name", "DsseWfp") },
		rollbackStore: doClearRollbackStore,
	}
}

// clearConfigStoreIfPresent clears the stored profile without creating its key.
//
// ★ configstore.ProductionRegistryBackend CREATES SOFTWARE\DSSE\Agent (2026-11-29, measured on Windows). In the
// rollback of a failed first install, MSI's own registry rollback has already removed that key by the time
// this runs, and opening it the usual way put the empty key back: the machine was left with
// HKLM\SOFTWARE\DSSE\Agent and no product. An uninstall reaches here while the key still exists, so for it
// nothing changes.
func clearConfigStoreIfPresent() error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, configstore.DefaultKeyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == registry.ErrNotExist {
		return nil
	}
	if err != nil {
		return err
	}
	_ = k.Close()
	be, err := configstore.ProductionRegistryBackend()
	if err != nil {
		return err
	}
	return configstore.Clear(be)
}

// removeEmptyProductKey removes SOFTWARE\DSSE once nothing is left under it. MSI removes it with its own keys,
// but not while the verifier record is still under it, and in a rollback the verifier record is removed after
// MSI's registry rollback has run. A key with any value or subkey left in it is not touched: it is not only
// ours. In an uninstall the product's own key is still under it here, so this does nothing there.
func removeEmptyProductKey() error {
	const path = `SOFTWARE\DSSE`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if err == registry.ErrNotExist {
		return nil
	}
	if err != nil {
		return err
	}
	info, err := k.Stat()
	_ = k.Close()
	if err != nil {
		return err
	}
	if info.SubKeyCount != 0 || info.ValueCount != 0 {
		return nil
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, path); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}

// Rollback cannot restore custom-action trust mutations safely. Hold the
// product inert and recover through the installed executable at this rollback stage. Never
// recreate a trust anchor, read a mutable key artifact, or start steering here.
func doHoldIncompleteUninstall(dir string) error {
	fmt.Fprintln(os.Stderr, "profileapply: MSI removal/rollback is INCOMPLETE; holding services disabled. Retry uninstall or explicitly reprovision; rollback does not restore removed trust.")
	return stopSteeringUnderHold(dir, true)
}

// prepareDriverReplacement stops the agent and clears its redirect: forward, before a version change replaces the
// driver (PrepareDriverReplacement), and in a rollback, before the previous version is put back
// (HoldFailedInstall, HoldIncompleteRemoval).
//
// ★ SEVENTH REVIEW, P1 (2026-12-07). The new version's agent lifts the installer's hold as soon as its redirect is
// armed, which is BEFORE the package commits. A failure after that — hardening the binaries, say — rolled back
// through here, which stopped the redirect with no hold in place, and the previous version came back with
// nothing steering and nothing blocking: a fail-closed endpoint open. So on a fail-closed endpoint the hold is
// placed again FIRST, and if it cannot be placed the redirect is not stopped (the step fails instead). Forward,
// HoldFailClosed has already placed it and this replaces it with the same rows in one transaction.
func prepareDriverReplacement(dir string) error { return stopSteeringUnderHold(dir, false) }

// stopSteeringUnderHold places the hold — pinned in a rollback, so a new agent that arms meanwhile cannot lift
// it (failclosedhold.PinKey) — and only then stops the services and clears the redirect.
func stopSteeringUnderHold(dir string, pinned bool) error {
	if _, err := holdFailClosed(dir, pinned); err != nil {
		return fmt.Errorf("the redirect is left running, because the fail-closed hold could not be placed before "+
			"stopping it: %w", err)
	}
	return recoverInstallerNetwork(holdInstallerServices, func() error {
		return runInstalledHelper(dir, "dsse-steer.exe", "--mode", "recover", "--recover-keep-services")
	})
}

func doRollbackFreshMachine(dir string) error {
	return rollbackFreshMachine(machineStateSteps(dir))
}

// dnsBackupLockName is the lock the agent takes beside its executable around the DNS backup
// (steer/dns_backup_lock_windows.go). The package also lists it for removal (RemoveDnsBackupLock), which covers a
// lock that was there before the uninstall began.
const dnsBackupLockName = "dsse_dns_resolver_backup.json.lock"

// removeDNSBackupLock removes the lock the recover took, once the recover has ended and released it. Only an
// empty file is removed: the lock never holds anything, so anything else at that name is not ours.
func removeDNSBackupLock(dir string) {
	p := filepath.Join(dir, dnsBackupLockName)
	fi, err := os.Lstat(p)
	if err != nil {
		return
	}
	if !fi.Mode().IsRegular() || fi.Size() != 0 {
		fmt.Fprintf(os.Stderr, "profileapply: left %s: it is not the agent's empty lock file\n", p)
		return
	}
	if err := os.Remove(p); err != nil {
		fmt.Fprintf(os.Stderr, "profileapply: the DNS backup lock %s could not be removed (%v); the folder will be left with it\n", p, err)
	}
}
