//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestALiveOverwrittenImageIsWithdrawnBeforeItsNextLaunch runs a signed copy of the System32 curl, lets the
// process-creation decision admit it, ends it, overwrites the same file with an unsigned one, and decides the
// next launch: the entry must be withdrawn (the table pushed without the path) and not come back. Real
// Authenticode, real file stamps, the same matcher and store throughout. Opt-in: DSSE_REPLACE_LIVETEST=1.
func TestALiveOverwrittenImageIsWithdrawnBeforeItsNextLaunch(t *testing.T) {
	if os.Getenv("DSSE_REPLACE_LIVETEST") != "1" {
		t.Skip("set DSSE_REPLACE_LIVETEST=1 to run against a real file")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "dsse-replace-probe.exe")
	signed, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, signed, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok := fileStampOf(p); !ok {
		t.Skip("no change journal on the temp volume")
	}
	cmd := exec.Command(p, "-sS", "--retry", "30", "--retry-delay", "1", "--retry-all-errors", "--connect-timeout", "2", "http://192.0.2.1:9/")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	nt := processImagePathNT(uint32(cmd.Process.Pid))
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if nt == "" {
		t.Fatal("no NT path for the probe")
	}

	rules := []string{"signed:dsse-replace-probe.exe"}
	rb := newAppBypass(nil)
	store := newVerifiedAppStore()
	inTable := func() bool {
		for _, x := range store.list() {
			if x == nt {
				return true
			}
		}
		return false
	}
	if ok, _ := admitCreatedProcess(rb, rules, store, p, nt, time.Now(), nil); !ok || !inTable() {
		t.Fatal("the signed file was not admitted")
	}
	withdrawn := 0
	admitCreatedProcess(rb, rules, store, p, nt, time.Now(), noErr(func() { withdrawn++ }))
	if withdrawn != 0 || !inTable() {
		t.Fatal("the unchanged file was judged again")
	}

	// The program has ended; the same file is overwritten in place with an unsigned image.
	unsigned := append([]byte(nil), signed...)
	unsigned[0x1000] ^= 0xff // a byte of code: the signed hash no longer matches; same size, same file
	if err := os.WriteFile(p, unsigned, 0o755); err != nil {
		t.Fatal(err)
	}
	tableAtWithdrawal := true
	readmitted, _ := admitCreatedProcess(rb, rules, store, p, nt, time.Now(), noErr(func() { withdrawn++; tableAtWithdrawal = inTable() }))
	if withdrawn != 1 || tableAtWithdrawal {
		t.Fatalf("withdrawn %d times; path still in the pushed table: %v", withdrawn, tableAtWithdrawal)
	}
	if readmitted || inTable() {
		t.Fatal("the unsigned file was admitted")
	}
	t.Logf("withdrawn before the decision; table now %v", store.list())
}
