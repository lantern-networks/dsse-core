//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestALiveRenamedProcessReachesTheTableUnderItsCreationPath runs a copy of the signed System32 curl, renames the
// copy while it runs, and puts the live process through the three paths with the real Authenticode check and the
// real file system. The table must receive the creation path: WFP classifies the renamed process's flows under
// that path (measured 2026-12-15 with an outbound rule bound to each path). Opt-in: DSSE_RENAME_LIVETEST=1.
func TestALiveRenamedProcessReachesTheTableUnderItsCreationPath(t *testing.T) {
	if os.Getenv("DSSE_RENAME_LIVETEST") != "1" {
		t.Skip("set DSSE_RENAME_LIVETEST=1 to run against a live renamed process")
	}
	dir := t.TempDir()
	orig := filepath.Join(dir, "dsse-rename-probe.exe")
	src, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orig, src, 0o755); err != nil {
		t.Fatal(err)
	}
	// TEST-NET-1 never answers: curl keeps retrying for the life of the test.
	cmd := exec.Command(orig, "-sS", "--retry", "30", "--retry-delay", "1", "--retry-all-errors", "--connect-timeout", "2", "http://192.0.2.1:9/")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	pid := uint32(cmd.Process.Pid)
	time.Sleep(500 * time.Millisecond)

	renamed := orig + ".old.1.9"
	if err := os.Rename(orig, renamed); err != nil {
		t.Fatal(err)
	}
	win32, ok := processImagePath(pid)
	nt := processImagePathNT(pid)
	if !ok || nt == "" {
		t.Fatal("cannot read the live process's paths")
	}
	if !strings.EqualFold(baseName(win32), filepath.Base(renamed)) {
		t.Fatalf("the Win32 path should follow the rename: %s", win32)
	}
	if !strings.EqualFold(baseName(nt), filepath.Base(orig)) {
		t.Fatalf("the native path should keep the creation name: %s", nt)
	}
	t.Logf("running file %s; creation path %s", win32, nt)

	rules := []string{"signed:dsse-rename-probe.exe"}
	now := time.Now()

	s := newVerifiedAppStore()
	scanRunningIntoStore(newAppBypass(nil), rules, s, now, nil)
	if !strings.Contains(strings.Join(s.list(), "\n"), nt) {
		t.Errorf("periodic scan: the table %v lacks the creation path %s", s.list(), nt)
	}
	if ok, _ := learnFromSteeredFlow(newAppBypass(nil), rules, newVerifiedAppStore(), steeredApp{win32: win32, nt: nt}, now, nil); !ok {
		t.Error("learn-on-steer did not admit the renamed signed process")
	}
	if ok, _ := admitCreatedProcess(newAppBypass(nil), rules, newVerifiedAppStore(), win32, nt, now, nil); !ok {
		t.Error("process creation did not admit the renamed signed process")
	}

	// An unsigned file now at the creation path: the key would bypass it too, so nothing is admitted.
	if err := os.WriteFile(orig, []byte("MZ not a signed image"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, _ := admitCreatedProcess(newAppBypass(nil), rules, newVerifiedAppStore(), win32, nt, now, nil); ok {
		t.Error("an unsigned file at the creation path was admitted on the renamed process's signature")
	}
	// Neither name: not admitted.
	if ok, _ := admitCreatedProcess(newAppBypass(nil), []string{"signed:something-else.exe"}, newVerifiedAppStore(), win32, nt, now, nil); ok {
		t.Error("admitted under a rule neither name matches")
	}
}
