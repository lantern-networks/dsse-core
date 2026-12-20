//go:build windows

package authenticode

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

// A file that carries its own Authenticode signature, and one that only a system catalog vouches for. The test
// needs both answers to be "yes" on this machine, so that a path read from freed memory shows up as a "no".
func signedFiles(t *testing.T) (embedded, catalogued string) {
	t.Helper()
	sys := os.Getenv("SystemRoot")
	if sys == "" {
		sys = `C:\Windows`
	}
	catalogued = filepath.Join(sys, "System32", "curl.exe")
	for _, c := range []string{
		filepath.Join(os.Getenv("ProgramFiles"), `Git\mingw64\libexec\git-core\git-remote-https.exe`),
		filepath.Join(os.Getenv("ProgramFiles"), `Git\git-bash.exe`),
		filepath.Join(os.Getenv("ProgramFiles"), `Windows Defender\MpCmdRun.exe`),
	} {
		if Valid(c) {
			embedded = c
			break
		}
	}
	if embedded == "" {
		t.Skip("no file with an embedded signature found on this machine")
	}
	if ok, _ := CatalogSignature(catalogued); !ok {
		t.Skipf("%s is not vouched for by a catalog on this machine", catalogued)
	}
	return embedded, catalogued
}

// TestATrustCheckIsRightWhileTheCollectorRuns calls WinVerifyTrust from several goroutines while others force
// collections and reuse freed memory. Every answer must match the one given when nothing else was running.
//
// When the structures handed to WinVerifyTrust are reachable only through a number, the collector may free the
// path buffer during the call: the call then reads whatever reused that memory (a wrong "no"), or memory that
// is gone (the process dies with an access violation, as the agent did on 2026-12-20).
func TestATrustCheckIsRightWhileTheCollectorRuns(t *testing.T) {
	embedded, catalogued := signedFiles(t)
	if testing.Short() {
		t.Skip("runs for several seconds")
	}

	stop := make(chan struct{})
	var churn sync.WaitGroup
	for i := 0; i < 2; i++ {
		churn.Add(1)
		go func() {
			defer churn.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				runtime.GC()
			}
		}()
	}
	churn.Add(1)
	go func() {
		defer churn.Done()
		var keep [][]uint16
		for {
			select {
			case <-stop:
				return
			default:
			}
			b := make([]uint16, 64+len(keep)%200)
			for i := range b {
				b[i] = 'X'
			}
			keep = append(keep, b)
			if len(keep) > 4096 {
				keep = keep[:0]
			}
		}
	}()

	var calls, wrong atomic.Int64
	deadline := time.Now().Add(6 * time.Second)
	var workers sync.WaitGroup
	for w := 0; w < 8; w++ {
		workers.Add(1)
		go func(w int) {
			defer workers.Done()
			for time.Now().Before(deadline) {
				var ok bool
				if w%2 == 0 {
					ok = Valid(embedded)
				} else {
					ok, _ = CatalogSignature(catalogued)
				}
				calls.Add(1)
				if !ok {
					wrong.Add(1)
				}
			}
		}(w)
	}
	workers.Wait()
	close(stop)
	churn.Wait()

	t.Logf("%d trust checks, %d wrong", calls.Load(), wrong.Load())
	if wrong.Load() != 0 {
		t.Fatalf("%d of %d trust checks answered \"not signed\" for a signed file while the collector ran", wrong.Load(), calls.Load())
	}
}

// TestTheTrustStructuresPointAtWhatTheyHand handles the structures WinVerifyTrust reads: every field that
// carries the address of Go memory must be a pointer the collector can see, never a number. A field changed
// back to uintptr fails here even on a run where the collector happened not to strike.
func TestTheTrustStructuresPointAtWhatTheyHand(t *testing.T) {
	for _, c := range []struct {
		typ    reflect.Type
		fields []string
	}{
		{reflect.TypeOf(winTrustData{}), []string{"pFile"}},
		{reflect.TypeOf(winTrustFileInfo{}), []string{"pcwszFilePath"}},
		{reflect.TypeOf(winTrustCatalogInfo{}), []string{"pcwszCatalogFilePath", "pcwszMemberTag", "pcwszMemberFilePath", "pbCalculatedFileHash"}},
	} {
		for _, name := range c.fields {
			f, ok := c.typ.FieldByName(name)
			if !ok {
				t.Fatalf("%s has no field %s", c.typ, name)
			}
			if k := f.Type.Kind(); k != reflect.Pointer && k != reflect.UnsafePointer {
				t.Errorf("%s.%s is a %s: the collector cannot see what it points at", c.typ, name, f.Type)
			}
		}
	}
	// The layout WinVerifyTrust expects on 64-bit Windows does not change with the field's type.
	if got, want := unsafe.Sizeof(winTrustData{}), uintptr(88); got != want {
		t.Errorf("WINTRUST_DATA is %d bytes, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(winTrustData{}.pFile), uintptr(40); got != want {
		t.Errorf("WINTRUST_DATA.pFile is at offset %d, want %d", got, want)
	}
}
