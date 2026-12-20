package updateplatform

// publisher_darwin.go — asking the two questions of the operating system. The judgement is in publisher.go;
// this file only runs the tools and refuses to guess when they cannot be run.

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ErrPublisherUntrusted is what a caller can test for: the bytes on disk are not a package this device's
// publisher built. It is deliberately DISTINCT from a digest mismatch — those bytes were not the ones named,
// these are the ones named by a manifest that should not have named them.
var ErrPublisherUntrusted = errors.New("the package was not built by the publisher this device trusts")

// ErrPublisherNotNamed is the refusal of a device whose configuration names no publisher: it cannot say whose
// packages it accepts, so it accepts none (RequirementMissingNote).
var ErrPublisherNotNamed = errors.New("this device names no package publisher")

// publisherToolTimeout bounds each tool. Both are local and answer in well under a second on a stapled package;
// a call that hangs would otherwise hang the updater's whole pass, and an update daemon that stops ticking is
// how a fleet stops being patchable.
const publisherToolTimeout = 60 * time.Second

// VerifyPublisher is the gate between a verified download and a privileged installer.
//
// It refuses in every direction that is not a clear pass, including "the tool would not run", because the
// alternative — treating an unanswerable question as a yes — is the failure this whole file exists to remove.
// The cost of refusing wrongly is that a device stays on the version it is already running, which is a state it
// was in a second ago and can be diagnosed from a report; the cost of passing wrongly is arbitrary code as root.
//
// ★ NOT CONFIGURED IS A REFUSAL TOO (0.5.2, decision C15). It used to return nil with a note, so that a Mac
// installed before this check existed could still update to a build that had it — and that left every such Mac
// installing as root on the strength of the manifest signature alone. Every published release's installer refuses
// a configuration without the field, so only Macs installed before the published releases are in this state, and
// they are reinstalled rather than kept on a path where a stolen manifest key is root.
func VerifyPublisher(pkgPath string, req PublisherRequirement) (note string, err error) {
	return verifyPublisherWithTool(pkgPath, req, publisherTool)
}

// publisherTool runs pkgutil and spctl for VerifyPublisher; a var so tests can answer for the two tools.
var publisherTool = runPublisherTool

// SetPublisherToolForTest makes VerifyPublisher ask run instead of pkgutil and spctl, for TESTS ONLY: a package that
// is not a signed release cannot otherwise pass, and whether the rollback paths reach a passing check is what they
// are tested on. Returns a function restoring the previous one.
func SetPublisherToolForTest(run func(name string, args ...string) (string, error)) func() {
	previous := publisherTool
	publisherTool = run
	return func() { publisherTool = previous }
}

func verifyPublisherWithTool(pkgPath string, req PublisherRequirement, runTool func(string, ...string) (string, error)) (note string, err error) {
	if !req.Configured() {
		return "", fmt.Errorf("%w: %s", ErrPublisherNotNamed, RequirementMissingNote)
	}

	sigOut, sigErr := runTool("/usr/sbin/pkgutil", "--check-signature", pkgPath)
	if sigOut == "" {
		// No output at all means the tool did not run — a missing binary, a sandbox, a machine mid-upgrade. The
		// answer is unknown, and unknown must not install.
		return "", fmt.Errorf("%w: pkgutil --check-signature could not be run on %s (%v), so who signed this "+
			"package is unknown — and a check that cannot run must not pass", ErrPublisherUntrusted, pkgPath, sigErr)
	}
	if err := parsePkgutilSignature(sigOut, req.TeamID); err != nil {
		return "", fmt.Errorf("%w: %v", ErrPublisherUntrusted, err)
	}
	if sigErr != nil {
		return "", fmt.Errorf("%w: pkgutil signature verification did not complete successfully: %v", ErrPublisherUntrusted, sigErr)
	}

	assessOut, assessErr := runTool("/usr/sbin/spctl", "--assess", "--type", "install", "-vv", pkgPath)
	if assessOut == "" {
		return "", fmt.Errorf("%w: spctl --assess could not be run on %s (%v), so whether this package was "+
			"notarized is unknown", ErrPublisherUntrusted, pkgPath, assessErr)
	}
	if err := parseSpctlAssessment(assessOut, req.TeamID); err != nil {
		return "", fmt.Errorf("%w: %v", ErrPublisherUntrusted, err)
	}
	if assessErr != nil {
		return "", fmt.Errorf("%w: spctl assessment did not complete successfully: %v", ErrPublisherUntrusted, assessErr)
	}

	return fmt.Sprintf("publisher verified: notarized Developer ID Installer, team %s", req.TeamID), nil
}

// VerifyPublisherFromConfig is the wiring the install paths use: read the requirement, then apply it.
//
// A configuration that cannot be READ refuses, and that is not the same rule as a configuration with no
// publisher field. This file is the one the updater already got its signing keys from moments earlier; if it
// has become unreadable since, the device cannot state what it trusts, and installing on the strength of a
// check whose parameters just vanished is the shape of the bug this product keeps finding in itself.
func VerifyPublisherFromConfig(configPath, pkgPath string) (note string, err error) {
	req, rerr := LoadPublisherRequirement(configPath)
	if rerr != nil {
		return "", fmt.Errorf("%w: this device's publisher requirement could not be read (%v), so it cannot say "+
			"whose packages it accepts", ErrPublisherUntrusted, rerr)
	}
	return VerifyPublisher(pkgPath, req)
}

// runPublisherTool returns whatever the tool printed, whether or not it exited zero.
//
// Keep output on failure so the caller can report the specific rejection. A
// successful exit and a trusted parsed verdict are both required for acceptance.
func runPublisherTool(name string, args ...string) (string, error) {
	// ★ CommandContext RATHER THAN A HAND-WRITTEN TIMEOUT (2026-08-13, thirtieth review #23). The first version
	// ran CombinedOutput in a goroutine and raced a time.After against it. On a timeout it returned while that
	// goroutine was still writing the shared out/err variables — a data race — and it leaked the goroutine for
	// as long as the tool took to die, in a daemon that runs this every pass. The kill was also guarded by a nil
	// check on cmd.Process, which is set inside CombinedOutput: a tool that hung before Start returned would not
	// have been killed at all.
	//
	// The context does all of it, correctly and in one line: it kills the process and CombinedOutput returns.
	ctx, cancel := context.WithTimeout(context.Background(), publisherToolTimeout)
	defer cancel()
	// CombinedOutput: spctl writes its verdict to stderr and pkgutil to stdout, and reading only one of them
	// depends on remembering which is which.
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s did not answer within %s", name, publisherToolTimeout)
	}
	return strings.TrimSpace(string(out)), err
}
