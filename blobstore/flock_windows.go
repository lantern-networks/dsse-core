//go:build windows

package blobstore

import "os"

// withFileLock runs fn without an inter-process lock on this platform.
//
// The stores this guards are Edge-side and the Edge runs on Linux; the agent does not use them. If that
// changes, LockFileEx is the equivalent — and this is a no-op rather than a silent nothing so that the day it
// matters, the gap is here to find rather than absent from the code.
func withFileLock(_ string, fn func() error) error { return fn() }

// lockOpenFile takes no lock on this platform, as withFileLock does not.
func lockOpenFile(_ *os.File, _ bool) (func(), error) { return func() {}, nil }

// flushWhatWasRead flushes nothing on this platform: a handle opened to read cannot be flushed here, and the
// stores this serves are Edge-side, on Linux (see withFileLock).
func flushWhatWasRead(_ *os.File) error { return nil }
