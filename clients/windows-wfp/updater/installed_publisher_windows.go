//go:build windows

package main

import (
	"fmt"
	"strings"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/svcconfig"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/updateplatform"
)

// installedUpdaterArgs reads the arguments the DsseUpdater service is registered with; a var so tests decide on a
// stand-in and never depend on what this machine has installed.
var installedUpdaterArgs = func() (args []string, found bool, err error) { return svcconfig.Args(serviceName) }

// installedPublisher is the publisher requirement of a run started by hand (--status, --once, --rollback,
// --rollback-to) on a device where the updater service is installed.
//
// ★ A HAND-RUN COMMAND USES THE PUBLISHER THE DEPLOYMENT INSTALLED. The MSI puts --update-publisher on the
// service's command line and nowhere else, so the documented rollback (dsse-updater.exe --rollback as an
// administrator) used to run with none: every rollback was refused once a missing publisher became a refusal,
// and --status described a device other than the one the service runs. The requirement is read from the
// protected service registration instead. A value typed by hand may confirm it and never replaces it: a missing
// one is reported as missing, an unreadable registration as unresolved, and a different hand-given value as a
// mismatch, and in each case nothing is installed or rolled back. With no updater service installed (a
// development build run from a folder) the hand-given value is all there is, and it is used.
func installedPublisher(explicit string) (req updateplatform.PublisherRequirement, source string) {
	explicit = strings.TrimSpace(explicit)
	args, found, err := installedUpdaterArgs()
	if err != nil {
		return updateplatform.UnresolvedPublisher(explicit, fmt.Sprintf("the %s service's registration could not be "+
			"read (%v)", serviceName, err)), "the " + serviceName + " service (unreadable)"
	}
	if !found {
		return updateplatform.ParsePublisherRequirement(explicit), "--update-publisher on this command line (no " +
			serviceName + " service is installed)"
	}
	source = "the " + serviceName + " service's registration"
	installed, present, ferr := svcconfig.FlagValue(args, "update-publisher")
	if ferr != nil {
		return updateplatform.UnresolvedPublisher(explicit, fmt.Sprintf("the %s service's --update-publisher "+
			"cannot be read unambiguously (%v)", serviceName, ferr)), source
	}
	installed = strings.TrimSpace(installed)
	if explicit != "" && (!present || !strings.EqualFold(explicit, installed)) {
		named := "names none"
		if present {
			named = fmt.Sprintf("names %q", installed)
		}
		return updateplatform.UnresolvedPublisher(explicit, fmt.Sprintf("--update-publisher %q was given on this "+
			"command line and the %s service %s; a value given by hand cannot replace the one this device was "+
			"installed with", explicit, serviceName, named)), source
	}
	return updateplatform.ParsePublisherRequirement(installed), source
}

// installedKeys reads the update-signing keys (--update-pin) and the rollout-plan key (--plan-pin) the DsseUpdater
// service is registered with, for a --status started by hand: the MSI puts them on the service's command line,
// beside the publisher, so a hand-run --status with none of its own used to count zero keys and announce that the
// device could never update. found=false means no service is installed; an error means the registration could not
// be read, which is not a count of zero.
func installedKeys() (updatePins, planPin string, found bool, err error) {
	args, found, err := installedUpdaterArgs()
	if err != nil || !found {
		return "", "", found, err
	}
	updatePins, _, uerr := svcconfig.FlagValue(args, "update-pin")
	if uerr != nil {
		return "", "", true, fmt.Errorf("the %s service's --update-pin: %w", serviceName, uerr)
	}
	planPin, _, perr := svcconfig.FlagValue(args, "plan-pin")
	if perr != nil {
		return "", "", true, fmt.Errorf("the %s service's --plan-pin: %w", serviceName, perr)
	}
	return updatePins, planPin, true, nil
}
