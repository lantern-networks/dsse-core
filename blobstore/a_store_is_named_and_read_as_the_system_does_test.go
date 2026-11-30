//go:build !windows

package blobstore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Ninth review, P2: a path with a link to a directory and ".." after it, to a store not written yet. The system
// opens "a/link/../store.json" in the directory ABOVE the one the link leads to; the store wrote its first file
// in "a", answered the write as done, and was empty when opened again by the same path.
func TestAPathThroughALinkAndUpIsWhereTheSystemFindsIt(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"a", "b/c"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "b", "c"), filepath.Join(root, "a", "link")); err != nil {
		t.Fatal(err)
	}
	path := root + "/a/link/../store.json"
	where, wrong := filepath.Join(root, "b", "store.json"), filepath.Join(root, "a", "store.json")

	p := openStore(t, path)
	if err := p.Save([]byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.AppendChange([]byte(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(where); err != nil {
		t.Fatalf("the store is not where the system opens it: %v", err)
	}
	if _, err := os.Stat(wrong); err == nil {
		t.Fatal("the store wrote a file in the directory the link stands in")
	}
	expect(t, path, `{"v":1}`, `{"n":1}`)

	// A link to a store not written yet, whose target goes through another link and up.
	pending := filepath.Join(root, "a", "pending.json")
	if err := os.Symlink("link/../later.json", pending); err != nil {
		t.Fatal(err)
	}
	if err := NewSnapshotAndChangesFile(pending).Save([]byte(`{"v":2}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "b", "later.json")); err != nil {
		t.Fatalf("a store given a link to a file not made yet did not make the file the link leads to: %v", err)
	}
	if fi, err := os.Lstat(pending); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced")
	}
	expect(t, pending, `{"v":2}`)

	// A name the system finds elsewhere than the store would is not written: a resolver that tidies the path
	// first finds "a", the system "b".
	resolve := resolveDirectory
	resolveDirectory = func(dir string) (string, error) { return filepath.EvalSymlinks(filepath.Clean(dir)) }
	defer func() { resolveDirectory = resolve }()
	fresh := root + "/a/link/../fresh.json"
	if err := NewSnapshotAndChangesFile(fresh).Save([]byte(`{"v":3}`)); err == nil {
		t.Fatal("a store wrote by a name it could not confirm the system gives")
	}
	for _, d := range []string{"a", "b"} {
		if _, err := os.Stat(filepath.Join(root, d, "fresh.json")); err == nil {
			t.Fatalf("a store refused the name and wrote in %q anyway", d)
		}
	}
	resolveDirectory = resolve
	for _, bad := range []string{root + "/a/..", root + "/a/.", root + "/a/"} {
		if err := NewSnapshotAndChangesFile(bad).Save([]byte(`{}`)); err == nil {
			t.Fatalf("a store wrote by %q, which names no file", bad)
		}
	}
	for _, beside := range []string{root + ".lock", filepath.Join(root, "a.lock")} {
		if _, err := os.Lstat(beside); err == nil {
			t.Fatalf("a path that names no file left %q beside a directory", beside)
		}
	}
}

// A store whose name is a link that leads nowhere is refused, as it always was; a store with nothing by its name
// is one never written.
func TestAStoreByALinkThatLeadsNowhereIsRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	if snapshot, changes, err := NewSnapshotAndChangesFile(path).LoadWithChanges(); err != nil || snapshot != nil || changes != nil {
		t.Fatalf("a store never written: %q %v %v", snapshot, changes, err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing.json"), path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewSnapshotAndChangesFile(path).LoadWithChanges(); err == nil {
		t.Fatal("a store by a link that leads nowhere was read as one never written")
	}
}

// Ninth review, P2: the store looked for its file, found none, and looked again by an ordinary read; a file made
// in between was read there without waiting for a record its writer was taking back. It is read between writes.
func TestAStoreMadeWhileItWasLookedForIsReadBetweenWrites(t *testing.T) {
	// The bytes of a store with one record, and of the same store with a second the writer is taking back.
	source, writer := newStoreFile(t, `{"v":1}`)
	if err := writer.AppendChange([]byte(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	kept := mustRead(t, source)
	if err := writer.AppendChange([]byte(`{"n":2}`)); err != nil {
		t.Fatal(err)
	}
	withTheRecord := mustRead(t, source)

	path := filepath.Join(t.TempDir(), "store.json")
	var made *os.File
	var unlock func()
	// Closed by the hook once the store is made and held: what the hook set is read after it.
	held := make(chan struct{})
	found := whenNoFileWasFound
	defer func() { whenNoFileWasFound = found }()
	whenNoFileWasFound = func() {
		whenNoFileWasFound = found
		defer close(held)
		// Another process makes the store now, and is in the middle of adding a record it will take back.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Error(err)
			return
		}
		if unlock, err = lockOpenFile(f, true); err != nil {
			t.Error(err)
			return
		}
		if _, err := f.Write(withTheRecord); err != nil {
			t.Error(err)
		}
		made = f
	}
	type read struct {
		changes int
		err     error
	}
	done := make(chan read, 1)
	go func() {
		_, changes, err := NewSnapshotAndChangesFile(path).LoadWithChanges()
		done <- read{len(changes), err}
	}()
	select {
	case <-held:
	case r := <-done:
		t.Fatalf("the premise: the store was looked for and not found (%d changes, %v)", r.changes, r.err)
	}
	if made == nil {
		t.Fatal("the premise: the store was made and held")
	}
	select {
	case r := <-done:
		t.Fatalf("a store made while it was looked for was read while a record stood unflushed in it: %d changes, %v", r.changes, r.err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := made.Truncate(int64(len(kept))); err != nil {
		t.Fatal(err)
	}
	unlock()
	_ = made.Close()
	r := <-done
	if r.err != nil || r.changes != 1 {
		t.Fatalf("read %d changes, %v; want the one that stands", r.changes, r.err)
	}
	if !bytes.Equal(mustRead(t, path), kept) {
		t.Fatal("the premise: the record was taken back")
	}
}
