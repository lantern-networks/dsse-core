//go:build windows

package main

// hold_files_windows.go — the small files the hold's recovery keeps beside the release tool, read and written only
// where an administrator's ownership can be shown.
//
// ★ TENTH REVIEW, P2-4 (2026-12-07). services-before.json (the start types a rollback restores) and pin-owner (the
// change that pinned the hold) were written and read in the release tool folder without the checks the tool
// itself gets: an existing folder was accepted as it was, and the files were opened by name. On a machine where a
// standard user had made that folder, or left a writable file in it, they could steer which services a privileged
// recovery starts, or which change may lift a pin. Now the folder is verified (rollbackstore.VerifyStoreAndPackage)
// before anything is written or read; a file is written to a fresh, exclusively created temporary name, claimed
// for Administrators and verified, and only then renamed into place; and a file is verified before it is read.
// What cannot be shown to be an administrator's is not used.

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/rollbackstore"
	"github.com/lantern-networks/dsse-core/durablefile"
)

// writeHoldFile writes name in the release tool folder as above.
func writeHoldFile(name string, data []byte) error {
	dir := holdToolDir()
	if err := ensureReleaseToolDir(dir); err != nil {
		return err
	}
	if err := verifyHoldPlace(dir, ""); err != nil {
		return fmt.Errorf("the release tool folder cannot be shown to be an administrator's: %w", err)
	}
	// durable-write: staged — the temporary file is given an ACL for SYSTEM and Administrators only and is
	// verified (owner, rights, content) before it is put in place; durablefile.Write can only set a mode.
	f, err := os.CreateTemp(dir, name+"-*.new")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync() // on the disk before it is put in place
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmp)
		}
	}()
	if werr != nil {
		return werr
	}
	if err := claimForAdministrators(tmp); err != nil {
		return err
	}
	if err := verifyHoldPlace(dir, tmp); err != nil {
		return err
	}
	if err := durablefile.Replace(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	keep = true
	return nil
}

// readHoldFile reads name from the release tool folder, only if the folder and the file can be shown to be an
// administrator's.
func readHoldFile(name string) ([]byte, error) {
	dir := holdToolDir()
	path := filepath.Join(dir, name)
	if err := verifyHoldPlace(dir, path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// appendHoldDecision appends one line to the decisions file, only in a verified folder, and only to a file that is
// either new (created exclusively, then claimed and verified) or verified as an administrator's (R4).
func appendHoldDecision(line string) {
	dir := holdToolDir()
	if ensureReleaseToolDir(dir) != nil || verifyHoldPlace(dir, "") != nil {
		return
	}
	path := filepath.Join(dir, holdDecisionsName)
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		_ = f.Close()
		_ = claimForAdministrators(path)
	}
	if verifyHoldPlace(dir, path) != nil {
		return
	}
	if f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString(line + "\r\n")
		_ = f.Close()
	}
}

// verifyHoldPlace is the rollback store's check; a var so a test can use a temporary folder, whose ancestors a
// standard user owns.
var verifyHoldPlace = rollbackstore.VerifyStoreAndPackage

// removeHoldFile removes name from the verified release tool folder.
func removeHoldFile(name string) {
	dir := holdToolDir()
	if verifyHoldPlace(dir, "") != nil {
		return
	}
	_ = os.Remove(filepath.Join(dir, name))
}
