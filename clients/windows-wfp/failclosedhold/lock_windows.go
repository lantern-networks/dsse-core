//go:build windows

package failclosedhold

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/datadir"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/rollbackstore"
	"golang.org/x/sys/windows"
)

// The machine-wide lock under which the hold is placed for an installer and under which a keeper decides to lift
// it.
//
// ★ F2 (2026-12-07). The updater places the hold, starts an installer, and only some seconds later does Windows
// Installer take Global\_MSIExecute. A keeper of an EARLIER change that saw steering come back in those seconds
// read "no installer is running" and lifted the hold the updater had just placed. The updater now places its
// hold PINNED, with an owner token, and starts the installer and that change's keeper, all under this lock; a
// keeper takes the same lock to decide, and lifts a pinned hold only when the pin is its own change's.
//
// ★ G1 (2026-12-07): A FILE, NOT A NAMED MUTEX. The first version was Global\DsseFailClosedHoldLock. A standard
// user may create a named mutex in Global\ too, and when the name already exists CreateMutex opens it whatever
// security this side asked for — so a standard user (or malware running as one) could create it first and hold
// it, and every agent update and rollback would time out on the lock for as long as they liked, and a keeper
// could never lift a hold. The lock is now an exclusive LockFileEx on a file in the release tool folder, which
// is SYSTEM and Administrators only and is verified as such before the file is opened (the rollback store's
// check). A standard user cannot open the file, so can neither take the lock nor hold it.

// lockFileName is the lock's file in the release tool folder.
const lockFileName = "hold.lock"

// lockDirSDDL is the release tool folder's descriptor when it has to be created here: owned by Administrators,
// protected, SYSTEM and Administrators only (the same as profileapply's and the rollback store's).
const lockDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// LockPath is the lock's file.
func LockPath() string {
	return filepath.Join(datadir.Root(), "fail-closed-hold", lockFileName)
}

// lockPathFor lets a test point the lock somewhere disposable.
var lockPathFor = LockPath

// verifyLockPlace is the rollback store's check; a var so a test can use a temporary folder, whose ancestors a
// standard user owns.
var verifyLockPlace = rollbackstore.VerifyStoreAndPackage

var errLockTimeout = errors.New("failclosedhold: the hold lock was not free in time")

// Lock takes the machine-wide lock, waiting up to timeout. The returned function releases it.
func Lock(timeout time.Duration) (func(), error) {
	path := lockPathFor()
	dir := filepath.Dir(path)
	if err := ensureLockDir(dir); err != nil {
		return nil, err
	}
	if err := verifyLockPlace(dir, ""); err != nil {
		return nil, fmt.Errorf("failclosedhold: the hold lock's folder cannot be shown to be an administrator's: %w", err)
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("failclosedhold: open the hold lock: %w", err)
	}
	if err := verifyLockPlace(dir, path); err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("failclosedhold: the hold lock's file cannot be shown to be an administrator's: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		ol := new(windows.Overlapped)
		err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
		if err == nil {
			return func() {
				_ = windows.UnlockFileEx(h, 0, 1, 0, new(windows.Overlapped))
				windows.CloseHandle(h)
			}, nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			windows.CloseHandle(h)
			return nil, fmt.Errorf("failclosedhold: take the hold lock: %w", err)
		}
		if time.Now().After(deadline) {
			windows.CloseHandle(h)
			return nil, errLockTimeout
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ensureLockDir creates the release tool folder, administrator-only from the start, if it is not there. An
// existing one is left as it is and judged by the verification that follows.
func ensureLockDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("failclosedhold: %s exists and is not a folder", dir)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if filepath.Clean(filepath.Dir(dir)) == filepath.Clean(datadir.Root()) {
		if _, err := datadir.Ensure(); err != nil {
			return err
		}
	}
	sd, err := windows.SecurityDescriptorFromString(lockDirSDDL)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, &sa); err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return fmt.Errorf("failclosedhold: create %s: %w", dir, err)
	}
	return nil
}
