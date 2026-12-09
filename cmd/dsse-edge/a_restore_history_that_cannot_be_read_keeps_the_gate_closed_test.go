package main

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

// The restore is finished and the read of the completed restores fails: the control plane must not serve as
// though no restore had happened — Edges take the windows it hands them as the whole set.
func TestAControlPlaneThatCannotReadItsRestoreHistoryDoesNotServe(t *testing.T) {
	savedGate, savedRead := deploymentRestoreGate, readRestoreHistory
	savedWindows, savedIDs := completedRestoreWindows.Load(), completedRestores.Load()
	t.Cleanup(func() {
		deploymentRestoreGate, readRestoreHistory = savedGate, savedRead
		completedRestoreWindows.Store(savedWindows)
		if savedIDs != nil {
			completedRestores.Store(savedIDs)
		}
	})
	completedRestoreWindows.Store(nil)
	backup, done := time.Now().Add(-3*time.Hour).UTC(), time.Now().Add(-time.Hour).UTC()
	failing := true
	readRestoreHistory = func(context.Context, *sql.DB) ([]deploymentRestoreRecord, error) {
		if failing {
			return nil, errors.New("context deadline exceeded")
		}
		return []deploymentRestoreRecord{{RestoreID: "restore-1", BackupTakenAt: backup, CompletedAt: &done}}, nil
	}

	// At start-up: refused, and closed.
	deploymentRestoreGate = &restoreGate{}
	if err := deploymentRestoreGate.arm(context.Background(), nil); err == nil {
		t.Fatal("start-up accepted a restore history it could not read")
	}
	if !deploymentRestoreGate.Pending() {
		t.Fatal("the gate opened with the restore history unread")
	}
	if got := completedRestoreWindowsNow(); len(got) != 0 {
		t.Fatalf("windows held from a read that failed: %+v", got)
	}

	// While running (the second stage has just finished on the leader): still not ready, and asked again.
	deploymentRestoreGate = &restoreGate{}
	deploymentRestoreGate.closed.Store(true)
	deploymentRestoreGate.reload()
	if !deploymentRestoreGate.closed.Load() {
		t.Fatal("the gate opened although the completed restores could not be read: every Edge is handed an empty set of restore windows")
	}
	failing = false
	deploymentRestoreGate.reload()
	if deploymentRestoreGate.closed.Load() {
		t.Fatal("the gate stayed closed after the history was read")
	}
	if got := completedRestoreWindowsNow(); len(got) != 1 || !got[0].Until.Equal(done) {
		t.Fatalf("the windows handed to Edges are %+v, want the completed restore's", got)
	}
}
