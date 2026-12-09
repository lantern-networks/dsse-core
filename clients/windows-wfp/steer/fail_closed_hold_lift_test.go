package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The installer's fail-closed hold admits nothing but loopback, this agent and DHCP. Nothing else lifts it in
// normal operation, so if the armed path stops calling liftFailClosedHold every upgraded fail-closed endpoint
// keeps every steer exclusion blocked for good — and nothing in a build or a smoke test notices.
func TestTheArmedRedirectLiftsTheFailClosedHold(t *testing.T) {
	src := readSource(t, "capture_wfp.go")
	armed := strings.Index(src, `steer_capture backend=wfp armed=%t`)
	if armed < 0 {
		t.Fatal("the armed log line moved; re-anchor this test on the point where the redirect is armed")
	}
	after := src[armed:]
	m := regexp.MustCompile(`(?s)if policyApplied \{\s*(//[^\n]*\n\s*)*liftFailClosedHold\(`).FindStringIndex(after)
	if m == nil || m[0] > 600 {
		t.Fatal("newWFPCapture no longer lifts the installer's fail-closed hold right after the redirect is armed " +
			"(if policyApplied { liftFailClosedHold(...) })")
	}
}

// The person's panic button lifts the hold; every caller that keeps the services (installer, watchdog,
// updater) must not, because they run inside the very window the hold keeps closed.
func TestOnlyThePanicButtonLiftsTheHold(t *testing.T) {
	src := readSource(t, "recover_windows.go")
	m := regexp.MustCompile(`(?s)if !keepServices \{\s*if found, err := failclosedhold\.Release\(\)`).FindString(src)
	if m == "" {
		t.Fatal("runRecover no longer lifts the fail-closed hold on the person's run (without --recover-keep-services), " +
			"or lifts it unconditionally — the installer's own recover during the driver replacement would then open the window")
	}
}

func readSource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// The watchdog decides "keep it closed and start the agent" from the posture the agent recorded when it armed
// (runstate.ValuePosture): the driver forgets the posture with the owner handle. Without this write a dead
// fail-closed agent is treated as on a box of unknown posture, and its redirect is removed.
func TestClaimingTheRedirectRecordsThePostureForTheWatchdog(t *testing.T) {
	src := readSource(t, "capture_wfp.go")
	if !regexp.MustCompile(`runstate\.WritePosture\(!cfg\.disarmOnAgentExit\)`).MatchString(src) {
		t.Fatal("newWFPCapture no longer records the posture (runstate.WritePosture(!cfg.disarmOnAgentExit)) when it claims the redirect")
	}
}
