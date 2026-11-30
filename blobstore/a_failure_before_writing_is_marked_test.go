package blobstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// Twelfth review of 2026-11-20: a write that failed before anything of it reached the file says so, with the mark a
// database's failure before COMMIT carries, so that a caller that took the change into memory puts it back. A
// record taken back says so too. One that may stand — flushed, and then the file reported an error — does not.
func TestAFailureBeforeWritingIsMarked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "inventory")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := NewSnapshotAndChangesFile(filepath.Join(dir, "store.json"))
	if err := p.Save([]byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}

	// A record whose write failed and was taken back.
	write := writeIntoOneFile
	writeIntoOneFile = func(*os.File, []byte, int64) (int, error) { return 0, errors.New("input/output error") }
	err := p.AppendChange([]byte(`{"b":2}`))
	writeIntoOneFile = write
	if !errors.Is(err, ErrWriteNotCommitted) {
		t.Fatalf("a record taken back: %v", err)
	}
	// A record flushed, and then an error: it may stand.
	closeFile := closeOneFile
	closeOneFile = func(f *os.File) error { _ = f.Close(); return errors.New("input/output error") }
	err = p.AppendChange([]byte(`{"c":3}`))
	closeOneFile = closeFile
	if err == nil || errors.Is(err, ErrWriteNotCommitted) {
		t.Fatalf("a record that may stand was said to have written nothing: %v", err)
	}

	// The writers' lock cannot be taken: nothing reaches the file, whole or as a record. The lock is a file beside
	// the store only where the system locks by files (flock_unix.go); on Windows the step is not there to fail.
	if runtime.GOOS != "windows" {
		lock := filepath.Join(dir, "store.json.lock")
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(lock, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := p.Save([]byte(`{"d":4}`)); !errors.Is(err, ErrWriteNotCommitted) {
			t.Fatalf("a whole write whose lock cannot be taken: %v", err)
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
	}

	// A file that cannot be replaced, and then cannot be opened to be written in place: it is as it was, and is
	// said to be, and the next write is not refused as if part of it stood (thirteenth review of 2026-11-20).
	before := mustRead(t, p.Path)
	writeThrough := writeThroughOneFile
	writeThroughOneFile = func(path string, _ []byte, _ os.FileMode) error {
		// And the file is out of reach as the write in place gives up: what stands there cannot be read.
		if err := os.Rename(path, path+".away"); err != nil {
			t.Fatal(err)
		}
		return beforeWriting(errors.New("open: permission denied"))
	}
	withWholeWrite(t, func(string, []byte, os.FileMode) error { return syscall.EBUSY }, func() {
		err = p.Save([]byte(`{"f":6}`))
	})
	writeThroughOneFile = writeThrough
	if rerr := os.Rename(p.Path+".away", p.Path); rerr != nil {
		t.Fatal(rerr)
	}
	if !errors.Is(err, ErrWriteNotCommitted) || !bytes.Equal(before, mustRead(t, p.Path)) {
		t.Fatalf("a write in place that could not open the file: %v", err)
	}
	if err := p.Save([]byte(`{"g":7}`)); err != nil {
		t.Fatalf("the write after it was refused: %v", err)
	}

	// A directory that cannot be used: nothing reaches the file, whole or as a record.
	if err := os.Rename(dir, dir+".kept"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Save([]byte(`{"d":4}`)); !errors.Is(err, ErrWriteNotCommitted) {
		t.Fatalf("a whole write whose directory cannot be used: %v", err)
	}
	if err := p.AppendChange([]byte(`{"e":5}`)); !errors.Is(err, ErrWriteNotCommitted) {
		t.Fatalf("a record whose directory cannot be used: %v", err)
	}
}

// The write in place says it wrote nothing when it could not open the file.
func TestAWriteInPlaceThatCannotOpenTheFileWroteNothing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no such directory", "store.json")
	if err := writeThroughInPlace(missing, []byte(`{"a":1}`), 0o600); !errors.Is(err, ErrWriteNotCommitted) {
		t.Fatalf("a write in place that could not open its file: %v", err)
	}
}

// Fourteenth review of 2026-11-20: a write in place whose first write put no byte in the file wrote nothing; one that
// put some may have left them.
func TestAWriteInPlaceOfNoByteWroteNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	if err := os.WriteFile(path, []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	write := writeIntoOneFile
	t.Cleanup(func() { writeIntoOneFile = write })
	writeIntoOneFile = func(*os.File, []byte, int64) (int, error) { return 0, errors.New("no space left on device") }
	if err := writeThroughInPlace(path, []byte(`{"b":2}`), 0o600); !errors.Is(err, ErrWriteNotCommitted) {
		t.Fatalf("a write of no byte: %v", err)
	}
	writeIntoOneFile = func(f *os.File, b []byte, at int64) (int, error) {
		n, _ := f.WriteAt(b[:1], at)
		return n, errors.New("no space left on device")
	}
	if err := writeThroughInPlace(path, []byte(`{"b":2}`), 0o600); err == nil || errors.Is(err, ErrWriteNotCommitted) {
		t.Fatalf("a write that put a byte in the file was said to have written nothing: %v", err)
	}
}
