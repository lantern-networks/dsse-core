//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The real fileStampOf on this machine's temp volume: an overwrite in place keeps the file number but not the
// stamp, even with the modification time put back; a missing file reads as absent.
func TestARealOverwriteInPlaceChangesTheStamp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tool.exe")
	if err := os.WriteFile(p, []byte("first content"), 0o644); err != nil {
		t.Fatal(err)
	}
	st1, ok := fileStampOf(p)
	if !ok {
		t.Skip("this volume keeps no change journal; fileStampOf reports unreadable, which callers treat as a different file")
	}
	if st1.absent || st1.usn == 0 {
		t.Fatalf("stamp of an existing file: %+v", st1)
	}
	again, _ := fileStampOf(p)
	if again != st1 {
		t.Fatalf("an unchanged file read two stamps: %+v then %+v", st1, again)
	}
	fi, _ := os.Stat(p)
	f, err := os.OpenFile(p, os.O_WRONLY, 0) // in place: same file number
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("other content"), 0); err != nil { // same size
		t.Fatal(err)
	}
	f.Close()
	if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	st2, ok := fileStampOf(p)
	if !ok {
		t.Fatal("stamp unreadable after the overwrite")
	}
	if st2.id != st1.id || st2.volume != st1.volume {
		t.Logf("the overwrite changed the file number too (%+v -> %+v)", st1, st2)
	}
	if st2 == st1 {
		t.Fatalf("an overwrite in place (same size, time set back) kept the stamp %+v", st1)
	}
	if st, ok := fileStampOf(filepath.Join(dir, "missing.exe")); !ok || !st.absent {
		t.Fatalf("a missing file: %+v ok=%v, want absent", st, ok)
	}
}
