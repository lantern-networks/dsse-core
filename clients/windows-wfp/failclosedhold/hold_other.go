//go:build !windows

package failclosedhold

import (
	"errors"
	"time"
)

var errNotWindows = errors.New("failclosedhold: the hold exists only on Windows")

// Place is Windows-only.
func Place(string) error { return errNotWindows }

// Release is Windows-only; elsewhere there is never a hold to lift.
func Release() (bool, error) { return false, nil }

// Present is Windows-only.
func Present() (int, bool, error) { return 0, false, errNotWindows }

// PlacePinned is Windows-only.
func PlacePinned(string) error { return errNotWindows }

// Pinned is Windows-only; elsewhere there is never a pin.
func Pinned() (bool, error) { return false, nil }

// Unpin is Windows-only; elsewhere there is never a pin.
func Unpin() (bool, error) { return false, nil }

// ReleaseUnlessPinned is Windows-only; elsewhere there is never a hold.
func ReleaseUnlessPinned() (bool, bool, error) { return false, false, nil }

// Lock is Windows-only; elsewhere there is no hold to guard.
func Lock(time.Duration) (func(), error) { return func() {}, nil }

// ReleaseAppBlocks is Windows-only; elsewhere there is never a block.
func ReleaseAppBlocks() ([]string, error) { return nil, nil }

// AppBlocksInPlace is Windows-only; elsewhere there is never a block.
func AppBlocksInPlace() ([]string, error) { return nil, nil }
