//go:build !windows

package blobstore

import (
	"fmt"
	"os"
	"syscall"
)

// withFileLock runs fn while holding an EXCLUSIVE advisory lock on a lock file beside path. Writers take it, and
// only writers: it is what keeps two of them from both reading a file, both finding it as they left it, and
// both writing.
//
// ★ COMPARING AND THEN WRITING IS NOT A COMPARE-AND-SWAP (2026-08-12, twenty-fourth review). The guard read
// the file, checked the bytes were the ones it last saw, and then wrote — three steps with nothing holding
// them together across processes. Two Edges could both read the same old contents, both find them unchanged,
// and both write; the second erased the first, which is the lost update the check was added to stop. A mutex
// inside one process cannot see the other one.
//
// An advisory lock CAN, and it is the kernel's: it is released when the descriptor closes, including when the
// process dies, so there is no stale-lock recovery to get wrong — the objection that usually makes a lockfile
// worse than the problem does not apply.
//
// It is a SEPARATE .lock file rather than the store itself, because the store is replaced by rename, and may
// not exist yet when the first two writers meet. A store kept as a snapshot and its changes gives it the file's
// one name (oneNameOf), so that a writer given a symbolic link to the file takes the same one.
//
// Readers do not take it. A reader waits on the file it reads (lockOpenFile), which every name of the file
// shares and which needs nothing a reader may not have (eighth review of 2026-11-19: a reader given a link to
// the ledger took a different lock file and read a change its writer was taking back; and a reader who could
// read a list could not open a lock file another user had made).
func withFileLock(path string, fn func() error) error {
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open %q: %w", lockPath, err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock %q: %w", lockPath, err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// lockOpenFile locks an open file itself: shared, for a reader, or exclusive, for a writer that changes the
// file where it stands. It is the file's lock, not a name's: whoever opened the file — by its path, through a
// symbolic link, by another hard link, through a mount of it alone — waits on the same one, and anybody who may
// read the file may take it. It returns what gives it up.
func lockOpenFile(f *os.File, exclusive bool) (func(), error) {
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		return nil, fmt.Errorf("lock %q: %w", f.Name(), err)
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }, nil
}

// flushWhatWasRead flushes a file opened to read it. What a reader reads may not be on the disk yet — a writer
// that stopped after writing a record and before flushing it leaves bytes every reader sees and a power cut
// takes away — and a store that answers on what it read flushes it first. A descriptor opened to read may be
// flushed.
func flushWhatWasRead(f *os.File) error { return f.Sync() }
