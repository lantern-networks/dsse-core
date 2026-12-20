package packaging

import (
	"encoding/xml"
	"io"
	"os"
	"strings"
	"testing"
)

func TestUninstallSequenceOwnsFailureAndRollback(t *testing.T) {
	b, err := os.ReadFile("DsseAgent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	defs, sequence := map[string]map[string]string{}, map[string]map[string]string{}
	d := xml.NewDecoder(strings.NewReader(string(b)))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := map[string]string{}
		for _, a := range el.Attr {
			attrs[a.Name.Local] = a.Value
		}
		switch el.Name.Local {
		case "CustomAction":
			defs[attrs["Id"]] = attrs
		case "Custom":
			sequence[attrs["Action"]] = attrs
		case "RemoveExistingProducts":
			if attrs["After"] != "InstallInitialize" {
				t.Fatal("old product removal is outside rollback transaction")
			}
		}
	}
	for _, id := range []string{"UninstallMachineState", "HoldIncompleteRemoval", "HoldFailedInstall", "RollbackWfpDriver", "PrepareDriverReplacement"} {
		if defs[id]["Return"] != "check" || defs[id]["Impersonate"] != "no" {
			t.Fatalf("unchecked/unprivileged %s: %v", id, defs[id])
		}
	}
	if sequence["UninstallMachineState"]["Before"] != "DeleteServices" || sequence["UninstallMachineState"]["Condition"] != `REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE` {
		t.Fatal(sequence["UninstallMachineState"])
	}
	// The removal a person starts from Settings begins unelevated and is elevated by consent. In that removal an
	// action pointing at the installed helper could not be started (1721) and the removal failed before the helper
	// ran; the package's own copy, told where the product is, is what starts there.
	if defs["UninstallMachineState"]["BinaryRef"] != "ProfileApplyBin" || defs["UninstallMachineState"]["FileRef"] != "" ||
		defs["UninstallMachineState"]["Execute"] != "deferred" ||
		defs["UninstallMachineState"]["ExeCommand"] != `--uninstall --install-dir "[INSTALLDIR]."` {
		t.Fatalf("the checked removal does not run from the package's own helper with the install directory: %v", defs["UninstallMachineState"])
	}
	if sequence["HoldIncompleteRemoval"]["Before"] != "StopServices" || sequence["HoldIncompleteRemoval"]["Condition"] != `REMOVE~="ALL"` {
		t.Fatal("rollback hold must follow native service restoration, including old-product rollback")
	}
	for _, id := range []string{"HoldIncompleteRemoval", "HoldFailedInstall", "RollbackWfpDriver"} {
		if defs[id]["BinaryRef"] != "ProfileApplyBin" || defs[id]["Execute"] != "rollback" {
			t.Fatal("rollback helper unavailable after file rollback", id)
		}
	}
	for _, detected := range []string{"WIX_UPGRADE_DETECTED", "WIX_DOWNGRADE_DETECTED", "DSSE_SAMEVERSION_DETECTED"} {
		if !strings.Contains(sequence["RollbackWfpDriver"]["Condition"], "NOT "+detected) {
			t.Fatal("fresh rollback may delete upgrade driver", detected)
		}
	}
	for _, obsolete := range []string{"ClearProfile", "ClearRollbackStore", "RecoverNetwork", "RemoveProvisionedAnchors", "RemoveInterceptionRoot", "UninstallWfpDriver"} {
		if defs[obsolete] != nil || sequence[obsolete] != nil {
			t.Fatal("unordered standalone cleanup remains", obsolete)
		}
	}
	if !strings.Contains(defs["RollbackWfpDriver"]["ExeCommand"], "--rollback-fresh-install") {
		t.Fatal("fresh rollback bypasses stop/recovery gate")
	}
	if sequence["InstallWfpDriver"]["After"] != "PrepareDriverReplacement" || sequence["PrepareDriverReplacement"]["After"] != "HoldFailedInstall" {
		t.Fatal("upgrade driver unload must follow checked explicit recovery with rollback already registered")
	}
}

// An install that begins unelevated and is elevated by consent - a double click - starts an installed executable
// with the rights of the person who started it. Once the executables are hardened that person cannot open them,
// so the action that hardens them is the last one, and no action that starts an installed executable comes after.
func TestTheExecutablesAreHardenedAfterEveryActionThatStartsOne(t *testing.T) {
	b, err := os.ReadFile("DsseAgent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	defs, sequence, order := map[string]map[string]string{}, map[string]map[string]string{}, []string{}
	d := xml.NewDecoder(strings.NewReader(string(b)))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := map[string]string{}
		for _, a := range el.Attr {
			attrs[a.Name.Local] = a.Value
		}
		switch el.Name.Local {
		case "CustomAction":
			defs[attrs["Id"]] = attrs
		case "Custom":
			sequence[attrs["Action"]] = attrs
			order = append(order, attrs["Action"])
		}
	}
	harden := defs["HardenAgentBinaries"]
	if harden["ExeCommand"] != "--harden-binaries" || harden["Execute"] != "deferred" || harden["Impersonate"] != "no" {
		t.Fatalf("the executables are not hardened by a step of their own: %v", harden)
	}
	// Its failure is the install's: a package that ignores it finishes as a success with an executable still
	// runnable by a standard user.
	if harden["Return"] != "check" {
		t.Fatalf("the package does not look at whether the executables were hardened (Return=%q)", harden["Return"])
	}
	if sequence["HardenAgentBinaries"]["Before"] != "InstallFinalize" || sequence["HardenAgentBinaries"]["Condition"] != "NOT REMOVE" {
		t.Fatalf("the hardening of the executables is not the last thing an install does: %v", sequence["HardenAgentBinaries"])
	}
	if strings.Contains(defs["HardenConfigStore"]["ExeCommand"], "binaries") {
		t.Fatal("the step in the middle of the install hardens the executables")
	}
	// Nothing that starts an installed executable is scheduled relative to it, or after it in the sequence.
	for action, where := range sequence {
		if where["After"] == "HardenAgentBinaries" {
			t.Fatalf("%s is scheduled after the executables are hardened", action)
		}
	}
	if order[len(order)-1] != "HardenAgentBinaries" {
		t.Fatalf("an action (%s) is listed after the hardening of the executables; a later one that starts an installed executable would fail when the install is elevated by consent", order[len(order)-1])
	}
}

// Replacing an installed agent captures the old service's authorities in an immediate action, which runs as the
// person who started the installer. Started by double click and elevated by consent, it cannot write the
// protected store and the installer stopped with a message nobody can act on. The package says what to do
// instead, before anything is changed - and only for a replacement not started with administrator rights.
func TestAReplacementNotStartedElevatedIsRefusedInWords(t *testing.T) {
	b, err := os.ReadFile("DsseAgent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	type launch struct{ condition, message string }
	var refusals []launch
	var noSelfUpdate map[string]string
	d := xml.NewDecoder(strings.NewReader(string(b)))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := map[string]string{}
		for _, a := range el.Attr {
			attrs[a.Name.Local] = a.Value
		}
		switch {
		case el.Name.Local == "Launch" && strings.Contains(attrs["Condition"], "MsiTrueAdminUser"):
			refusals = append(refusals, launch{attrs["Condition"], attrs["Message"]})
		case el.Name.Local == "UpgradeVersion" && attrs["Property"] == "DSSE_NO_SELF_UPDATE_DETECTED":
			noSelfUpdate = attrs
		}
	}
	// ★ 0.5.2 H12: the versions before 0.5.1 have no automatic update. Detected only for the wording: a row that
	// is not OnlyDetect would make RemoveExistingProducts act on it.
	if noSelfUpdate["Maximum"] != "0.5.1" || noSelfUpdate["IncludeMaximum"] != "no" || noSelfUpdate["OnlyDetect"] != "yes" ||
		noSelfUpdate["Minimum"] != "" {
		t.Fatalf("the versions that cannot update themselves are not detected as every version before 0.5.1, detect only: %v", noSelfUpdate)
	}
	if len(refusals) != 2 {
		t.Fatalf("want one refusal over a version that updates itself and one over a version that does not, got %d", len(refusals))
	}
	const base = "Installed OR REMOVE OR MsiTrueAdminUser OR NOT (WIX_UPGRADE_DETECTED OR WIX_DOWNGRADE_DETECTED OR DSSE_SAMEVERSION_DETECTED)"
	var overSelfUpdating, overOld *launch
	for i := range refusals {
		r := &refusals[i]
		switch r.condition {
		case base + " OR DSSE_NO_SELF_UPDATE_DETECTED":
			overSelfUpdating = r
		case base + " OR NOT DSSE_NO_SELF_UPDATE_DETECTED":
			overOld = r
		default:
			t.Fatalf("the condition %q lets through something other than what the single condition let through, or refuses more", r.condition)
		}
		for _, says := range []string{"Run as administrator", "[OriginalDatabase]", "Nothing has been changed"} {
			if !strings.Contains(r.message, says) {
				t.Fatalf("the refusal does not say %q: %s", says, r.message)
			}
		}
	}
	if overSelfUpdating == nil || overOld == nil {
		t.Fatal("the two refusals are not split by whether the installed version updates itself")
	}
	if !strings.Contains(overSelfUpdating.message, "automatic update") {
		t.Fatalf("over 0.5.1 or later the automatic update is a real alternative and is not offered: %s", overSelfUpdating.message)
	}
	if strings.Contains(strings.ToLower(overOld.message), "automatic") || strings.Contains(strings.ToLower(overOld.message), "wait") {
		t.Fatalf("over 0.5.0 or older the refusal sends its user to wait for an update that never comes: %s", overOld.message)
	}
}
