//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ★ 0.5.2 H14: after a removal that succeeded, the record the removal wrote (bound to no change) is removed; a record
// an update in progress owns is left to its keeper; no record is not an error.
func TestTheRemovalsServicesRecordIsForgottenAndAChangesIsKept(t *testing.T) {
	savedDir, savedVerify, savedHold := escrowDirOverride, verifyHoldPlace, holdStillInPlace
	escrowDirOverride = t.TempDir()
	verifyHoldPlace = func(string, string) error { return nil } // a temporary folder's ancestors are the user's
	holdStillInPlace = func() (bool, error) { return false, nil }
	defer func() { escrowDirOverride, verifyHoldPlace, holdStillInPlace = savedDir, savedVerify, savedHold }()
	if err := os.MkdirAll(holdToolDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(holdToolDir(), servicesBeforeName)
	write := func(owner string) {
		if err := os.MkdirAll(holdToolDir(), 0o700); err != nil { // the removal takes the whole folder away
			t.Fatal(err)
		}
		b, _ := json.Marshal(servicesRecord{Owner: owner, Taken: time.Now().UTC(), Types: map[string]uint32{"DsseSteer": 2}, Running: map[string]bool{}})
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := doForgetUninstallRecord(); err != nil {
		t.Fatalf("no record is not an error: %v", err)
	}

	write("")
	if err := doForgetUninstallRecord(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the removal's own record was left behind")
	}

	write("a1b2c3")
	if err := doForgetUninstallRecord(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a record an update in progress owns was removed; its keeper finishes it")
	}

	// A record that cannot be read is no state to put back: it goes too.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := doForgetUninstallRecord(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("an unreadable record was left behind")
	}
}
