//go:build !darwin && !linux && !freebsd

package deploymentcrl

import (
	"fmt"
	"os"
)

func lockIssuerLedger(_ *os.File) error {
	return fmt.Errorf("deployment CRL issuer operations require an OS file lock")
}
func unlockIssuerLedger(_ *os.File) {}

func tryLockIssuerLedger(_ *os.File) (bool, error) {
	return false, fmt.Errorf("deployment CRL issuer operations require an OS file lock")
}

// MatchOwnerToDirectory has nothing to do where the issuer cannot run.
func MatchOwnerToDirectory(string) error { return nil }
