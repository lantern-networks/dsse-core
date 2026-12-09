//go:build windows

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/wfpstate"
)

// ★ Fifth review, P1-4: after a failed change the hold is lifted only when steering is confirmed back.
func TestAfterAFailedChangeTheHoldIsLiftedOnlyWhenSteeringIsConfirmedBack(t *testing.T) {
	armed := wfpstate.State{Armed: true, OwnerPresent: true, ProxyPID: 4242}
	for _, c := range []struct {
		name string
		r    wfpstate.Reading
		lift bool
	}{
		{"steering is back", wfpstate.Reading{Present: true, Known: true, State: armed}, true},
		{"no driver (a rollback that unloaded it)", wfpstate.Reading{Present: false, Known: true}, false},
		{"driver does not answer", wfpstate.Reading{Present: true, Known: false}, false},
		{"not armed (services left stopped)", wfpstate.Reading{Present: true, Known: true, State: wfpstate.State{}}, false},
		{"observe-only", wfpstate.Reading{Present: true, Known: true, State: wfpstate.State{Armed: true, ObserveOnly: true, OwnerPresent: true}}, false},
		{"armed with nobody behind it", wfpstate.Reading{Present: true, Known: true, State: wfpstate.State{Armed: true}}, false},
		{"the zero reading", wfpstate.Reading{}, false},
	} {
		lift, why := liftAfterFailedChange(c.r)
		if lift != c.lift || why == "" {
			t.Errorf("%s: lift=%v (%q), want %v", c.name, lift, why, c.lift)
		}
	}
}

// The release tool lives under ProgramData, outside the product folder a rollback restores, and the command
// an administrator is given names it and the release flag.
func TestTheReleaseToolIsOutsideTheProductFolder(t *testing.T) {
	p := holdReleaseToolPath(`C:\ProgramData\DSSE`)
	if p != `C:\ProgramData\DSSE\fail-closed-hold\profileapply.exe` {
		t.Fatalf("release tool at %s", p)
	}
	cmd := holdReleaseCommand(p)
	if !strings.Contains(cmd, p) || !strings.Contains(cmd, "--release-fail-closed-hold") {
		t.Fatalf("release command %q", cmd)
	}
}

// The installer's side, read from its source: the hold is kept unless the driver confirms steering; the
// release tool is placed BEFORE the hold, and a failure to place it stops the change; the old "ask the restored
// version" branch that lifted the hold on no answer is gone.
func TestTheInstallerKeepsTheHoldAndPlacesTheReleaseToolFirst(t *testing.T) {
	b, err := os.ReadFile("fail_closed_hold_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	after := regexp.MustCompile(`(?s)\nfunc doAfterFailedChange\(.*?\n\}\n`).Find(b)
	if after == nil {
		t.Fatal("doAfterFailedChange not found")
	}
	// U1: it never lifts the hold or removes a pin itself; it hands the hold to a keeper.
	if regexp.MustCompile(`failclosedhold\.(Release|Unpin|ReleaseUnlessPinned)\(|doReleaseFailClosedHold\(`).Match(after) ||
		!regexp.MustCompile(`(?s)claimAfterFailedChange\(\).*?afterStartKeeper\(0, owner\)`).Match(after) {
		t.Error("doAfterFailedChange lifts the hold or removes a pin itself instead of handing it to a keeper")
	}
	if strings.Contains(string(b), "restoredVersionKnowsTheHold") {
		t.Error("the branch that lifted the hold when the restored version gave no answer is back")
	}
	hold := regexp.MustCompile(`(?s)\nfunc holdFailClosed\(.*?\n\}\n`).Find(b)
	if hold == nil {
		t.Fatal("holdFailClosed not found")
	}
	if !regexp.MustCompile(`(?s)placeHoldReleaseTool\(\).*?if err != nil \{\s*return .*?if err := place\(agent\); err != nil`).Match(hold) {
		t.Error("the release tool is not placed (checked) before the hold")
	}
}
