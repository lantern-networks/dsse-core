//go:build windows

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// R4-1: the uninstall lifts the withdrawn-exclusion blocks a fail-closed agent leaves when it dies; no agent is left
// to lift them. And the DNS backup lock the uninstall's own recover creates is removed after that recover, or
// C:\Program Files\DSSE is left behind holding it (Windows Installer decided what to remove before it existed).
func TestTheUninstallLiftsTheBlocksAndRemovesTheLockAfterTheRecover(t *testing.T) {
	b, err := os.ReadFile("uninstall_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)func machineStateSteps\(.*?recover: func\(\) error \{(.*?)\n\t\t\},`).FindSubmatch(b)
	if m == nil {
		t.Fatal("machineStateSteps has no recover step")
	}
	step := string(m[1])
	order := regexp.MustCompile(`(?s)"--mode", "recover".*?removeDNSBackupLock\(dir\).*?doReleaseFailClosedHold\(.*?doReleaseAppBlocks\(`)
	if !order.MatchString(step) {
		t.Fatalf("the recover step must run the recover, then remove the lock, lift the hold and lift the blocks:\n%s", step)
	}
}

func TestOnlyTheEmptyLockIsRemoved(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, dnsBackupLockName)
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	removeDNSBackupLock(dir)
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Fatalf("the empty lock is still there: %v", err)
	}
	removeDNSBackupLock(dir) // nothing there: nothing to do
	if err := os.WriteFile(lock, []byte("not a lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	removeDNSBackupLock(dir)
	if _, err := os.Stat(lock); err != nil {
		t.Fatalf("a file with content at the lock's name was removed: %v", err)
	}
}
