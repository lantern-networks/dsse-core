package main

import (
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
)

// 12-14 lab: a device installed fail-open, in a deployment with three regions, was reported as "blocks when
// the Edge is unreachable", and its capture armed with disarm_on_agent_exit=false (posture: fail-closed).
// The CP's region failover moves an install-time fail-open into TerminalFailOpen, and both places read
// FailOpen alone.

func TestTheInstallChoiceOfFailOpenSurvivesTheRegionPosture(t *testing.T) {
	cases := []struct {
		name        string
		installOpen bool
		regions     bool // the CP's signed posture turns region failover on (several regions)
		want        bool
	}{
		{"fail-open, one region", true, false, true},
		{"fail-open, several regions", true, true, true},
		{"fail-closed, one region", false, false, false},
		{"fail-closed, several regions", false, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rp := applyCPPosture(c.installOpen, false, 10*time.Second,
				agentpolicy.SteeringPosturePayload{RegionFailover: c.regions})
			if got := installChoseFailOpen(rp.FailOpen, rp.TerminalFailOpen); got != c.want {
				t.Fatalf("installChoseFailOpen(FailOpen=%v, Terminal=%v) = %v, want %v",
					rp.FailOpen, rp.TerminalFailOpen, got, c.want)
			}
		})
	}
}

// The report and the driver's exit policy are both decided in main_windows.go; neither may read *failOpen
// alone, or the device with several regions goes back to saying (and doing) fail-closed.
func TestTheReportAndTheExitPolicyReadTheInstallChoice(t *testing.T) {
	src, err := os.ReadFile("main_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"disarmOnAgentExit", "FailOpenConfigured"} {
		re := regexp.MustCompile(`(?m)^\s*` + field + `:\s*(.+?),\s*$`)
		ms := re.FindAllSubmatch(src, -1)
		if len(ms) == 0 {
			t.Fatalf("%s is not set in main_windows.go", field)
		}
		for _, m := range ms {
			if string(m[1]) != "installChoseFailOpen(*failOpen, terminalFailOpen)" {
				t.Errorf("%s is set from %q; it must be installChoseFailOpen(*failOpen, terminalFailOpen)", field, m[1])
			}
		}
	}
}
