//go:build windows

package main

import (
	"strings"
	"testing"
)

// fakeFiles stands in for the file system's file stamps (fileStampOf) until the test ends. A path not set reads
// as an existing file with the zero stamp, which matches a signature result primed with the zero stamp, so a
// test that only primes the signature cache reads its primed results.
type fakeFiles struct {
	stamps     map[string]fileStamp
	unreadable map[string]bool
}

func useFakeFiles(t *testing.T) *fakeFiles {
	t.Helper()
	f := &fakeFiles{stamps: map[string]fileStamp{}, unreadable: map[string]bool{}}
	prev := fileStampOf
	fileStampOf = func(path string) (fileStamp, bool) {
		k := strings.ToLower(path)
		if f.unreadable[k] {
			return fileStamp{}, false
		}
		return f.stamps[k], true
	}
	t.Cleanup(func() { fileStampOf = prev })
	return f
}

func (f *fakeFiles) set(path string, st fileStamp) { f.stamps[strings.ToLower(path)] = st }
func (f *fakeFiles) absent(path string)            { f.set(path, fileStamp{absent: true}) }
func (f *fakeFiles) cannotRead(path string)        { f.unreadable[strings.ToLower(path)] = true }

// prime records a signature result for the file now at path, as cachedSignature would after verifying it.
func (f *fakeFiles) prime(b *appBypass, path string, r sigResult) {
	k := strings.ToLower(path)
	r.stamp = f.stamps[k]
	b.sigCache[k] = r
}

func stampN(n byte) fileStamp { return fileStamp{volume: 7, id: [16]byte{n}, usn: int64(n) * 100} }
