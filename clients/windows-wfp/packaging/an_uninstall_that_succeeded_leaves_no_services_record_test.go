package packaging

import (
	"encoding/xml"
	"io"
	"os"
	"strings"
	"testing"
)

// ★ 0.5.2 H14: the services record the removal writes before it disables the services is removed only once the
// removal has succeeded — a COMMIT action, which a failed removal's rollback never runs, so the record stays for the
// rollback that needs it. It runs from the package's own helper (the installed files are gone by then), on a removal
// a person or a tool asked for and not on the old product's removal inside an upgrade.
func TestAnUninstallThatSucceededLeavesNoServicesRecord(t *testing.T) {
	b, err := os.ReadFile("DsseAgent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	defs, seq := map[string]map[string]string{}, map[string]map[string]string{}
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
			seq[attrs["Action"]] = attrs
		}
	}
	ca := defs["ForgetUninstallRecord"]
	if ca["Execute"] != "commit" || ca["Impersonate"] != "no" || ca["BinaryRef"] != "ProfileApplyBin" || ca["FileRef"] != "" ||
		ca["ExeCommand"] != "--forget-uninstall-record" {
		t.Fatalf("the record must be forgotten by a commit action from the package's own helper: %v", ca)
	}
	s := seq["ForgetUninstallRecord"]
	if s["After"] != "UninstallMachineState" || s["Condition"] != seq["UninstallMachineState"]["Condition"] {
		t.Fatalf("the record must be forgotten on the same removals the checked removal runs on, after it: %v", s)
	}
}
