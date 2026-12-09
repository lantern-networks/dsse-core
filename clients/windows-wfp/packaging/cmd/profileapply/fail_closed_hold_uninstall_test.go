package main

import (
	"os"
	"regexp"
	"testing"
)

// An uninstall must lift the installer's fail-closed hold: once the product is gone there is no agent left to
// lift it, and the machine would reach nothing but loopback with nothing installed to say why. The recover the
// uninstall runs keeps the hold on purpose (--recover-keep-services), so the release has to be its own step.
func TestUninstallLiftsTheFailClosedHold(t *testing.T) {
	b, err := os.ReadFile("uninstall_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)func machineStateSteps\(.*?recover: func\(\) error \{.*?doReleaseFailClosedHold\(`).Find(b)
	if m == nil {
		t.Fatal("machineStateSteps' recover step no longer lifts the fail-closed hold; an uninstall would leave it in place")
	}
}

// The hold is placed only through Decide, and it is checked: a placement failure must stop the version change.
func TestPlacingTheHoldIsDecidedAndChecked(t *testing.T) {
	b, err := os.ReadFile("fail_closed_hold_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`failclosedhold\.Decide\(`).Find(b) == nil {
		t.Error("doHoldFailClosed does not go through failclosedhold.Decide (fail-open endpoints must be left alone)")
	}
	if regexp.MustCompile(`(?s)if err := place\(agent\); err != nil \{\s*return`).Find(b) == nil {
		t.Error("a failed placement no longer returns an error; the upgrade would carry on with the endpoint open")
	}
}

// A failed version change keeps the hold unless the callout driver confirms steering is back
// (after_failed_change_test.go). Measured 2026-12-05: lifting it unconditionally opened a fail-closed box after a
// failed update; fifth review, P1-4: lifting it when the restored version gave no answer did the same.

// DsseSteer and DsseWatchdog restart on failure: set on every install and upgrade, from the step that runs on
// all of them. A crashed agent that stays dead keeps a fail-closed box refusing until a person comes.
func TestEveryInstallSetsRestartOnFailure(t *testing.T) {
	main, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`(?s)case \*reconcileStart:\s*(//[^\n]*\n\s*)*ensureRestartOnFailure\(\)`).Find(main) == nil {
		t.Fatal("--reconcile-start-type no longer calls ensureRestartOnFailure")
	}
	src, err := os.ReadFile("restart_on_failure_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"DsseSteer"`, `"DsseWatchdog"`, `mgr.ServiceRestart`, `SetRecoveryActions(`} {
		if !regexp.MustCompile(regexp.QuoteMeta(want)).Match(src) {
			t.Errorf("restart_on_failure_windows.go lacks %s", want)
		}
	}
}
