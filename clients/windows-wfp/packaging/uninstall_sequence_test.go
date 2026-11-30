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
	var condition, message string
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
		if !ok || el.Name.Local != "Launch" {
			continue
		}
		c, m := "", ""
		for _, a := range el.Attr {
			switch a.Name.Local {
			case "Condition":
				c = a.Value
			case "Message":
				m = a.Value
			}
		}
		if strings.Contains(c, "MsiTrueAdminUser") {
			condition, message = c, m
		}
	}
	if condition == "" {
		t.Fatal("the package has no condition for a replacement started without administrator rights")
	}
	// Each of these lets the install through; losing one refuses something that works today.
	for _, passes := range []string{"Installed", "REMOVE", "MsiTrueAdminUser",
		"NOT (WIX_UPGRADE_DETECTED OR WIX_DOWNGRADE_DETECTED OR DSSE_SAMEVERSION_DETECTED)"} {
		if !strings.Contains(" OR "+condition+" OR ", " OR "+passes+" OR ") {
			t.Fatalf("the condition %q no longer lets %q through", condition, passes)
		}
	}
	for _, says := range []string{"Run as administrator", "[OriginalDatabase]", "Nothing has been changed"} {
		if !strings.Contains(message, says) {
			t.Fatalf("the refusal does not say %q: %s", says, message)
		}
	}
}
