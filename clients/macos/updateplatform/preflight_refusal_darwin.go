//go:build darwin

package updateplatform

import (
	"fmt"
	"io"
	"os"
	"path"
	"syscall"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

var _ agentupdate.PreflightRefusals = (*Platform)(nil)

// preflightRefusalOwner is the only owner whose record, and whose directory, is believed: root, which runs the
// preinstall and the updater. A variable only so tests, which cannot create root's files, can name themselves;
// nothing in production sets it.
var preflightRefusalOwner uint32

// PreflightRefusal reports the preinstall's record that it refused target, changing nothing, at or after since.
//
// ★ A RECORD THAT CANNOT BE TRUSTED IS NO RECORD, and the attempt is counted as if nothing had been written.
// Believed only when the directory and the file are root's and nobody else may write them, the file is a plain
// file reached without a link, and its contents bind it to this attempt (matchPreflightRefusal). Anyone else
// able to write there could otherwise keep a failing release from ever being poisoned on this Mac.
func (p *Platform) PreflightRefusal(target string, since time.Time) (string, bool) {
	raw, ok := readTrustedPreflightRefusal(PreflightRefusalPath())
	if !ok {
		return "", false
	}
	return matchPreflightRefusal(raw, target, since)
}

// ClearPreflightRefusal removes the record. One already gone is not an error.
func (p *Platform) ClearPreflightRefusal() error {
	if err := os.Remove(PreflightRefusalPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", PreflightRefusalPath(), err)
	}
	return nil
}

// readTrustedPreflightRefusal returns the record's bytes when it and its directory pass the ownership checks.
func readTrustedPreflightRefusal(file string) ([]byte, bool) {
	dir, err := os.Lstat(path.Dir(file))
	if err != nil || !dir.IsDir() || !ownedByRootAndClosed(dir) {
		return nil, false
	}
	named, err := os.Lstat(file)
	if err != nil || !named.Mode().IsRegular() || !ownedByRootAndClosed(named) || named.Size() > maxPreflightRefusalBytes {
		return nil, false
	}
	// Opened without following a link and asked again of what was opened, so the bytes read are the file just
	// checked and not whatever the name pointed at a moment later.
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !ownedByRootAndClosed(opened) || !os.SameFile(named, opened) {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxPreflightRefusalBytes+1))
	if err != nil || len(raw) > maxPreflightRefusalBytes {
		return nil, false
	}
	return raw, true
}

// ownedByRootAndClosed says whether fi belongs to the trusted owner and neither its group nor anyone else may write it.
func ownedByRootAndClosed(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != preflightRefusalOwner {
		return false
	}
	return fi.Mode().Perm()&0o022 == 0
}
