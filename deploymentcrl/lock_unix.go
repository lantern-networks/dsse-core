//go:build darwin || linux || freebsd

package deploymentcrl

import (
	"os"
	"path/filepath"
	"syscall"
)

func lockIssuerLedger(file *os.File) error { return syscall.Flock(int(file.Fd()), syscall.LOCK_EX) }
func unlockIssuerLedger(file *os.File)     { _ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN) }

// tryLockIssuerLedger takes the lock if no one holds it, and answers whether it did.
func tryLockIssuerLedger(file *os.File) (bool, error) {
	err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == syscall.EWOULDBLOCK {
		return false, nil
	}
	return err == nil, err
}

// MatchOwnerToDirectory gives path the owner of the directory it is in, when this process runs as root. The
// certificate renewal service runs as root in its container, and what it writes beside the deployment's records must
// stay readable by the account that owns the deployment directory — the one that runs the revocation.
func MatchOwnerToDirectory(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	info, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return os.Lchown(path, int(st.Uid), int(st.Gid))
}
