package packaging

import (
	"regexp"
	"strings"
	"testing"
)

// ★ MEASURED 2026-12-05 on sa.lab051: an admin upgrade of a fail-closed endpoint sent everything out
// uninspected for ~100 s, from the old agent's clean stop until the new one armed. The fix is the hold the new
// package places before RemoveExistingProducts takes the running version down. These pin the parts of the
// package that make it work; each was chosen because getting it wrong reopens the window or locks a machine
// out, and neither shows up in a build that "succeeds".
func TestTheFailClosedHoldIsPlacedBeforeTheRunningVersionIsTakenDown(t *testing.T) {
	w := wxs(t)

	def := caDefinition(t, w, "HoldFailClosed")
	for _, want := range []string{`BinaryRef="ProfileApplyBin"`, `--hold-fail-closed`, `Execute="immediate"`,
		`Return="check"`} {
		if !strings.Contains(def, want) {
			t.Errorf("HoldFailClosed lacks %s:\n%s\n(BinaryRef: it runs before this package's files exist; "+
				"immediate: a deferred action before RemoveExistingProducts makes Windows Installer refuse the "+
				"package with error 2613, measured; check: an upgrade that cannot hold must stop)", want, def)
		}
	}
	seq := scheduled(t, w, "HoldFailClosed")
	if !strings.Contains(seq, `After="CaptureBeforeUpgrade"`) || !strings.Contains(w, `<Custom Action="CaptureBeforeUpgrade" Before="RemoveExistingProducts"`) {
		t.Errorf("HoldFailClosed is not scheduled before RemoveExistingProducts (after CaptureBeforeUpgrade):\n%s\n"+
			"RemoveExistingProducts is where the old agent is stopped; a hold placed after it is placed too late", seq)
	}
	if !strings.Contains(seq, "WIX_UPGRADE_DETECTED") || !strings.Contains(seq, "DSSE_SAMEVERSION_DETECTED") ||
		!strings.Contains(seq, "WIX_DOWNGRADE_DETECTED") || !strings.Contains(seq, "NOT REMOVE") {
		t.Errorf("HoldFailClosed must run on every version change (upgrade, same version, the updater's "+
			"downgrade rollback) and never on a removal:\n%s", seq)
	}
	// ★ Seventh review (2026-12-07): a repair stops DsseSteer too (ServiceControl Stop="both").
	if !strings.Contains(seq, "Installed AND REINSTALL AND NOT REMOVE") {
		t.Errorf("HoldFailClosed does not run on a repair, which stops the agent and clears the redirect:\n%s", seq)
	}
}

func TestAFailedVersionChangeLiftsTheHold(t *testing.T) {
	w := wxs(t)
	for id, exit := range map[string]string{"ReleaseFailClosedHoldOnError": "error", "ReleaseFailClosedHoldOnCancel": "cancel"} {
		def := caDefinition(t, w, id)
		for _, want := range []string{`--after-failed-change`, `--install-dir`, `BinaryRef="ProfileApplyBin"`, `Execute="immediate"`} {
			if !strings.Contains(def, want) {
				t.Errorf("%s lacks %s:\n%s\n(the version a failed change restores may predate the hold and "+
					"would never lift it)", id, want, def)
			}
		}
		if !strings.Contains(scheduled(t, w, id), `OnExit="`+exit+`"`) {
			t.Errorf("%s is not run when the session ends in %s; a failed or cancelled change would leave the hold", id, exit)
		}
	}
}

func caDefinition(t *testing.T, w, id string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<CustomAction Id="` + id + `".*?/>`).FindString(w)
	if m == "" {
		t.Fatalf("no CustomAction %s in DsseAgent.wxs", id)
	}
	return m
}

func scheduled(t *testing.T, w, id string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<Custom Action="` + id + `".*?/>`).FindString(w)
	if m == "" {
		t.Fatalf("CustomAction %s is defined but never scheduled", id)
	}
	return m
}

// ★ E6, 2026-12-05. Restart-on-failure is set by profileapply (ensureRestartOnFailure), not by the package's
// MsiServiceConfigFailureActions table: WiX wrote that table's actions as text and the upgrade failed with
// error 1939 ("is an invalid Failure Action"), measured. Keep the table out.
func TestThePackageDoesNotCarryTheFailureActionsTableThatBrokeTheUpgrade(t *testing.T) {
	if strings.Contains(wxs(t), "ServiceConfigFailureActions") {
		t.Fatal("DsseAgent.wxs carries ServiceConfigFailureActions again; an upgrade with it failed with error 1939. " +
			"Restart-on-failure is set by profileapply --reconcile-start-type (ensureRestartOnFailure)")
	}
}
