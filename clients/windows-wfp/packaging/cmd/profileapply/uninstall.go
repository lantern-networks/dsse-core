package main

import (
	"errors"
	"fmt"
)

type cleanupStep struct {
	name string
	run  func() error
}

// runCleanup attempts every independent step and preserves every failure. Callers
// keep dependent phases separate: a failed recovery must never unload the driver,
// and a failed removal must never discard the packages needed to repair it.
func runCleanup(steps ...cleanupStep) error {
	var problems []error
	for _, step := range steps {
		if err := step.run(); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", step.name, err))
		}
	}
	return errors.Join(problems...)
}

type uninstallSteps struct {
	stop, recover, anchors, profile, verifier, driver, rollbackStore func() error
}

// uninstallMachine does not promise to undo irreversible trust removal. On any
// error MSI must report failure; its rollback finalizer holds services stopped
// and disabled. PEM evidence and reinstall escrow remain available for an
// idempotent retry. No rollback path re-trusts a removed CA or adopts an old pin.
func uninstallMachine(s uninstallSteps) error {
	if err := recoverInstallerNetwork(s.stop, s.recover); err != nil {
		return err
	}
	if err := runCleanup(cleanupStep{"remove anchors", s.anchors},
		cleanupStep{"clear profile", s.profile}, cleanupStep{"clear verifier", s.verifier}); err != nil {
		return err
	}
	if err := runCleanup(cleanupStep{"remove driver", s.driver}); err != nil {
		return err
	}
	return runCleanup(cleanupStep{"clear rollback store", s.rollbackStore})
}

func recoverInstallerNetwork(stop, recover func() error) error {
	if err := runCleanup(cleanupStep{"stop services", stop}); err != nil {
		return err
	}
	return runCleanup(cleanupStep{"recover network", recover})
}

// rollbackFreshMachine puts a machine back after a first install that failed: as an uninstall leaves it.
//
// ★ WHAT THE FAILED INSTALL WROTE OUTSIDE THE PACKAGE COMES BACK OUT (2026-11-29). Windows Installer undoes what
// it tracks — files, services, the product's registration. The install's own steps also write things it does
// not track, and the rollback stopped the services, recovered the network, removed the driver, and left the
// rest on a machine the product is not on:
//
//   - the trust provisioning added: the deployment's inspection root — and, where the deployment issued it, the
//     portal's authority — in the machine's trusted roots. Taken back by the accounting an uninstall uses: only
//     the fingerprints provisioning recorded that it added, so a root the administrator trusted beforehand stays;
//   - the stored profile and the verifier's record of the keys and publisher in force (measured on Windows: the
//     publisher requirement was still in the registry after the rollback);
//   - the package kept for rolling back to — the very package whose install had just failed (measured too).
//
// The order is the uninstall's. Nothing is taken out while the services might still be inspecting with it, so a
// failure to stop or recover leaves the rest where it is and says so; after that every removal is attempted,
// and any one failing fails the step.
func rollbackFreshMachine(s uninstallSteps) error {
	if err := recoverInstallerNetwork(s.stop, s.recover); err != nil {
		return err
	}
	return runCleanup(cleanupStep{"take back the trust this install added", s.anchors},
		cleanupStep{"clear profile", s.profile}, cleanupStep{"clear verifier", s.verifier},
		cleanupStep{"remove fresh-install driver", s.driver},
		cleanupStep{"clear rollback store", s.rollbackStore})
}
