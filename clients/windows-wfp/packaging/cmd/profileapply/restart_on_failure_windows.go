//go:build windows

package main

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc/mgr"
)

// restartOnFailureServices are the services the SCM restarts when their process dies.
var restartOnFailureServices = []string{"DsseSteer", "DsseWatchdog"}

// restartOnFailureActions: the same values the watchdog's own --service-install sets.
var restartOnFailureActions = []mgr.RecoveryAction{
	{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
}

// restartOnFailureResetSeconds is when the SCM forgets earlier failures: one day.
const restartOnFailureResetSeconds = 86400

// ensureRestartOnFailure gives DsseSteer and DsseWatchdog SCM restart actions.
//
// ★ E6, 2026-12-05. The MSI-installed DsseSteer had no failure actions, so an agent that crashed stayed dead;
// on a fail-closed device that is a box refusing every connection until a person comes (before the watchdog
// change, worse: the watchdog then opened it). Set here, from the ReconcileSteerStartType action that runs on
// every install and upgrade, rather than in the package's MsiServiceConfigFailureActions table: WiX wrote that
// table's actions as text ("restart") where Windows Installer expects numbers, and the upgrade failed with
// error 1939 ("is an invalid Failure Action"), measured on the same day.
//
// Best-effort and loud: a service that will not take restart actions is still worth installing, and the
// watchdog starts a dead DsseSteer on a fail-closed box as the second line.
func ensureRestartOnFailure() {
	m, err := mgr.Connect()
	if err != nil {
		fmt.Printf("profileapply: ★ could not reach the service manager to set restart-on-failure: %v\n", err)
		return
	}
	defer m.Disconnect()
	for _, name := range restartOnFailureServices {
		s, err := m.OpenService(name)
		if err != nil {
			fmt.Printf("profileapply: ★ %s: not set to restart on failure (%v)\n", name, err)
			continue
		}
		if err := s.SetRecoveryActions(restartOnFailureActions, restartOnFailureResetSeconds); err != nil {
			fmt.Printf("profileapply: ★ %s: could not set restart-on-failure: %v\n", name, err)
		} else {
			fmt.Printf("profileapply: %s restarts on failure (5 s, 5 s, 30 s; counts reset after a day)\n", name)
		}
		s.Close()
	}
}
