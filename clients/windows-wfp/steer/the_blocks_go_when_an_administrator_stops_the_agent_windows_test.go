//go:build windows

package main

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

// R4-1: on a fail-closed endpoint the withdrawn-exclusion blocks outlive a dead agent. They go when an
// administrator stops the service (pass-through by design; the capture cleared the driver's table) and with the
// person's recover. Not with the recover the installer, watchdog and updater run (--recover-keep-services): that is
// the window they exist for.
func TestTheBlocksGoWhenAnAdministratorStopsTheAgentOrRunsRecover(t *testing.T) {
	svc, err := os.ReadFile("service_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	stopBranch := regexp.MustCompile(`(?s)default:\s*fmt\.Println\("dsse-steer: stopping on an SCM stop request"\)(.*?)\n\t\}`).FindSubmatch(svc)
	if stopBranch == nil || !strings.Contains(string(stopBranch[1]), "releaseWithdrawnExclusionBlocks(") {
		t.Fatal("the SCM stop does not lift the withdrawn-exclusion blocks")
	}
	for _, other := range []string{"case workErr != nil:", "case !stopWasRequested:"} {
		i := strings.Index(string(svc), other)
		j := strings.Index(string(svc), "default:\n\t\tfmt.Println(\"dsse-steer: stopping on an SCM stop request\")")
		if i < 0 || j < 0 || strings.Contains(string(svc)[i:j], "releaseWithdrawnExclusionBlocks(") {
			t.Fatalf("the blocks must stay when the agent stops without being asked (%s)", other)
		}
	}
	rec, err := os.ReadFile("recover_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)// 6\. The withdrawn-exclusion blocks.*?if !keepServices \{(.*?)\n\t\}`).FindSubmatch(rec)
	if m == nil || !strings.Contains(string(m[1]), "releaseWithdrawnExclusionBlocks(") {
		t.Fatal("the person's recover does not lift the withdrawn-exclusion blocks, or the keep-services recover does")
	}
}

func TestTheReleaseSaysWhatItLiftedAndFailsLoud(t *testing.T) {
	prev := releaseAppBlocks
	t.Cleanup(func() { releaseAppBlocks = prev })
	releaseAppBlocks = func() ([]string, error) { return []string{`\Device\HarddiskVolume3\Program Files\X\tool.exe`}, nil }
	out := captureStdouterr(t, func() {
		if err := releaseWithdrawnExclusionBlocks("on the SCM stop"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "lifted 1 withdrawn-exclusion block(s) on the SCM stop: tool.exe") {
		t.Fatalf("output: %s", out)
	}
	releaseAppBlocks = func() ([]string, error) { return nil, errors.New("FwpmEngineOpen0: 0x5") }
	out = captureStdouterr(t, func() {
		if err := releaseWithdrawnExclusionBlocks("by recover"); err == nil {
			t.Fatal("a failed release reported success")
		}
	})
	if !strings.Contains(out, "could not lift every withdrawn-exclusion block by recover") {
		t.Fatalf("output: %s", out)
	}
}
