package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 12-14 lab: the first connection of a freshly started, signature-excluded git-remote-https.exe went through
// the Edge, while the log said it had been "decided at process creation, before its first flow".

func TestALateDecisionSaysItsFirstConnectionMayHaveBeenSteered(t *testing.T) {
	quick := processCreationDecisionLine("git-remote-https.exe", 40*time.Millisecond, 1000)
	if !strings.Contains(quick, "before its first flow") || strings.Contains(quick, "may have gone through") {
		t.Fatalf("a decision inside the hold must say it came first: %q", quick)
	}
	late := processCreationDecisionLine("large-tool.exe", 3400*time.Millisecond, 1000)
	if strings.Contains(late, "before its first flow") {
		t.Fatalf("a decision after the hold must not claim it came before the first flow: %q", late)
	}
	for _, want := range []string{"large-tool.exe", "3400 ms", "1000 ms", "may have gone through the Edge"} {
		if !strings.Contains(late, want) {
			t.Errorf("the late line does not say %q: %q", want, late)
		}
	}
	if at := processCreationDecisionLine("x.exe", 1000*time.Millisecond, 1000); strings.Contains(at, "before its first flow") {
		t.Errorf("a decision that used the whole hold is late: %q", at)
	}
}

// The hold must be long enough for a first Authenticode check (27-133 ms measured on the lab box for git),
// and cannot exceed what the driver accepts.
func TestTheLaunchHoldOutlastsAFirstSignatureCheck(t *testing.T) {
	src, err := os.ReadFile("capture_wfp_procnotify_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	hold := constInt(t, src, "procHoldMs")
	ceiling := constInt(t, src, "driverProcHoldCeilingMs")
	if hold < 500 {
		t.Errorf("procHoldMs = %d; a first signature check of an ordinary image takes up to ~130 ms plus the policy push", hold)
	}
	if hold > ceiling {
		t.Errorf("procHoldMs = %d is over the driver's ceiling %d; the driver would clamp it", hold, ceiling)
	}
	drv, err := os.ReadFile("../driver/driver.c")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`if \(ms > (\d+)\) ms = (\d+);`).FindSubmatch(drv)
	if m == nil {
		t.Fatal("driver.c no longer clamps WaitBlockMs the way this test reads")
	}
	if got, _ := strconv.Atoi(string(m[1])); got != ceiling {
		t.Errorf("driverProcHoldCeilingMs = %d but driver.c clamps at %d", ceiling, got)
	}
}

// The process-creation callback must not share the sweep's matcher: verifyAgainstRules holds that matcher's
// lock across the Authenticode check, so a launch would wait behind the scan of every running process.
func TestALaunchDoesNotWaitBehindTheSweep(t *testing.T) {
	src, err := os.ReadFile("capture_wfp_appid_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "go runProcEventWatcher(")
	if i < 0 {
		t.Fatal("the process-creation callback is gone")
	}
	cb := s[i:]
	if j := strings.Index(cb, "sweep(monotonicNow())"); j > 0 {
		cb = cb[:j]
	}
	// The callback hands the launch to decideLaunch, which verifies; follow it there.
	if !strings.Contains(cb, "decideLaunch(procRB,") {
		t.Error("the process-creation callback does not verify with its own matcher (procRB)")
	}
	if strings.Contains(cb, "decideLaunch(rb,") || strings.Contains(cb, "admitCreatedProcess(rb,") || strings.Contains(cb, "verifyAgainstRules(rb,") {
		t.Error("the process-creation callback verifies with the sweep's matcher (rb)")
	}
	k := strings.Index(s, "func decideLaunch(")
	if k < 0 {
		t.Fatal("decideLaunch is gone")
	}
	dl := s[k:]
	if e := strings.Index(dl, "\n}\n"); e > 0 {
		dl = dl[:e]
	}
	if !strings.Contains(dl, "admitCreatedProcess(procRB,") || strings.Contains(dl, "(rb,") {
		t.Error("decideLaunch does not verify with the matcher it was handed (procRB)")
	}
	if !strings.Contains(cb, "processCreationDecisionLine(") {
		t.Error("the process-creation callback does not say when its decision came too late")
	}
}

func constInt(t *testing.T, src []byte, name string) int {
	t.Helper()
	m := regexp.MustCompile(`(?m)^const ` + name + ` = (\d+)`).FindSubmatch(src)
	if m == nil {
		t.Fatalf("const %s not found", name)
	}
	n, _ := strconv.Atoi(string(m[1]))
	return n
}
