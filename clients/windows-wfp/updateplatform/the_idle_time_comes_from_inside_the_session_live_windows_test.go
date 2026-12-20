//go:build windows

package updateplatform

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// ★ 0.5.2 B8, on this PC. These start a reporter inside the console session, which needs what the DsseUpdater
// service has: SYSTEM (SeTcbPrivilege). Run as SYSTEM with DSSE_B8_LIVETEST=1 (a scheduled task, say).

// TestHelperReportLastInput is the reporter when the test binary is started as one.
func TestHelperReportLastInput(t *testing.T) {
	if os.Getenv("DSSE_B8_REPORTER") != "1" {
		t.Skip("started by the live tests inside a session")
	}
	os.Exit(ReportLastInput(os.Stdout))
}

func needSystemLive(t *testing.T) uint32 {
	t.Helper()
	if os.Getenv("DSSE_B8_LIVETEST") != "1" {
		t.Skip("set DSSE_B8_LIVETEST=1 and run as SYSTEM to start a reporter in the console session")
	}
	console := windows.WTSGetActiveConsoleSessionId()
	if console == 0xFFFFFFFF {
		t.Skip("no console session")
	}
	os.Setenv("DSSE_B8_REPORTER", "1") // the reporter inherits this process's environment
	saved := reporterCommand
	reporterCommand = func() (string, string, error) {
		exe, err := os.Executable()
		return exe, "-test.run=^TestHelperReportLastInput$", err
	}
	t.Cleanup(func() { reporterCommand = saved })
	return console
}

// The service's whole path: the device's idle time is known, and the log line says what it read.
func TestLiveTheDeviceIdleTimeIsKnown(t *testing.T) {
	console := needSystemLive(t)
	idle, ok := reporterIdle(console)
	if !ok {
		t.Fatal("the reporter in the console session gave no idle time")
	}
	c := (&Platform{}).Conditions(time.Now())
	if !c.IdleKnown {
		t.Fatalf("Conditions: the idle time is still unknown (%s)", DescribeSessions())
	}
	t.Logf("B8 console session %d: reporter idle=%v; Conditions idle=%v in-use=%v/%v; %s",
		console, idle.Round(time.Second), c.IdleFor.Round(time.Second), c.InUse, c.InUseKnown, DescribeSessions())
}

// A reporter that the OS places in another session than the one asked for is not read.
func TestLiveAReporterInAnotherSessionIsNotRead(t *testing.T) {
	console := needSystemLive(t)
	saved := reporterSession
	reporterSession = func(pid uint32) (uint32, error) { s, err := saved(pid); return s + 1, err }
	t.Cleanup(func() { reporterSession = saved })
	exe, arg, _ := reporterCommand()
	if out, err := runReporterInSession(console, exe, arg); !errors.Is(err, errReporterWrongPlace) || out != "" {
		t.Fatalf("a reporter in the wrong session: %q %v", out, err)
	}
}

// Without SeTcbPrivilege (an administrator who is not SYSTEM) no reporter starts, and the reading is unknown.
func TestWithoutSystemNoReporterStarts(t *testing.T) {
	if strings.EqualFold(os.Getenv("USERNAME"), os.Getenv("COMPUTERNAME")+"$") || os.Getenv("DSSE_B8_LIVETEST") == "1" {
		t.Skip("this one is for an ordinary account")
	}
	exe, _ := os.Executable()
	if _, err := runReporterInSession(windows.WTSGetActiveConsoleSessionId(), exe, "-test.run=^$"); err == nil {
		t.Fatal("a reporter started in another session without SeTcbPrivilege")
	}
}
