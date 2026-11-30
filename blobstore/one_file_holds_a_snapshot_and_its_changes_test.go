package blobstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/durablefile"
)

// These tests read the store the way another process starting now would, after every step: what is on disk is
// the only thing a failure leaves behind.

func openStore(t *testing.T, path string) *SnapshotAndChangesFile {
	t.Helper()
	p := NewSnapshotAndChangesFile(path)
	if _, _, err := p.LoadWithChanges(); err != nil {
		t.Fatal(err)
	}
	return p
}

// newStoreFile is a store written whole once, by the process returned.
func newStoreFile(t *testing.T, snapshot string) (string, *SnapshotAndChangesFile) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.json")
	p := openStore(t, path)
	if err := p.Save([]byte(snapshot)); err != nil {
		t.Fatal(err)
	}
	return path, p
}

func storeWithOneChange(t *testing.T) (string, *SnapshotAndChangesFile) {
	t.Helper()
	path, p := newStoreFile(t, `{"v":1}`)
	if err := p.AppendChange([]byte(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	return path, p
}

// expect is what a process starting now reads, and that reading it changed nothing.
func expect(t *testing.T, path, snapshot string, changes ...string) {
	t.Helper()
	before, _ := os.ReadFile(path)
	got, gotChanges, err := NewSnapshotAndChangesFile(path).LoadWithChanges()
	if err != nil {
		t.Fatalf("a start could not read the store: %v", err)
	}
	read := make([]string, 0, len(gotChanges))
	for _, c := range gotChanges {
		read = append(read, string(c))
	}
	if string(got) != snapshot || fmt.Sprint(read) != fmt.Sprint(changes) {
		t.Fatalf("a start reads %q and %v; want %q and %v", got, read, snapshot, changes)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("reading the store changed its file")
	}
}

func refusedAsDamaged(t *testing.T, path string) {
	t.Helper()
	before, _ := os.ReadFile(path)
	if _, _, err := NewSnapshotAndChangesFile(path).LoadWithChanges(); !errors.Is(err, ErrFileDamaged) {
		t.Fatalf("a start opened a damaged store: %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a damaged file was changed")
	}
}

// onlyTheStoreAndItsLock fails if anything else stands in the store's directory: there is one file.
func onlyTheStoreAndItsLock(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if name := e.Name(); name != filepath.Base(path) && name != filepath.Base(path)+".lock" {
			t.Fatalf("%q stands beside the store", name)
		}
	}
}

func failing(n int, seam *func(*os.File) error) func() {
	original := *seam
	*seam = func(f *os.File) error {
		if n > 0 {
			n--
			return errors.New("input/output error")
		}
		return original(f)
	}
	return func() { *seam = original }
}

func withWholeWrite(t *testing.T, write func(path string, data []byte, perm os.FileMode) error, call func()) {
	t.Helper()
	original := writeWholeFile
	writeWholeFile = write
	defer func() { writeWholeFile = original }()
	call()
}

func TestOneFileHoldsTheSnapshotAndItsChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	p := openStore(t, path)
	if err := p.AppendChange([]byte(`{"n":0}`)); err == nil {
		t.Fatal("a change was recorded in a store that has no snapshot yet")
	}
	if err := p.Save([]byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if err := p.AppendChange([]byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, path, `{"v":1}`, `{"n":1}`, `{"n":2}`, `{"n":3}`)
	if n, size := p.ChangesRecorded(); n != 3 || size <= 0 {
		t.Fatalf("%d changes of %d bytes are counted", n, size)
	}
	// A process starting now goes on recording.
	q := openStore(t, path)
	if err := q.AppendChange([]byte(`{"n":4}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":1}`, `{"n":1}`, `{"n":2}`, `{"n":3}`, `{"n":4}`)
	// Writing the whole leaves the snapshot and no changes, in one file.
	if err := q.Save([]byte(`{"v":2}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":2}`)
	if n, _ := q.ChangesRecorded(); n != 0 {
		t.Fatalf("%d changes are counted after the whole was written", n)
	}
	onlyTheStoreAndItsLock(t, path)
	// The snapshot alone is refused where changes stand after it.
	if err := q.AppendChange([]byte(`{"n":5}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSnapshotAndChangesFile(path).Load(); err == nil {
		t.Fatal("the snapshot was handed back alone while changes stand after it")
	}
	if snapshot, changes, in, err := ReadSnapshotAndChanges(mustRead(t, path)); err != nil || !in || string(snapshot) != `{"v":2}` || len(changes) != 1 {
		t.Fatalf("the bytes of the file read as %q and %d changes (in this form %v, %v)", snapshot, len(changes), in, err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A file earlier releases wrote is the snapshot alone. It is read as it is, and the first whole write gives it
// this form.
func TestAFileOfAnEarlierReleaseIsReadAndThenWrittenInThisForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	if err := os.WriteFile(path, []byte(`{"entries":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"entries":{}}`)
	p := openStore(t, path)
	if err := p.AppendChange([]byte(`{"n":1}`)); err == nil {
		t.Fatal("a change was added to a file that is the snapshot alone")
	}
	if _, _, in, err := ReadSnapshotAndChanges(mustRead(t, path)); in || err != nil {
		t.Fatalf("an earlier release's file was taken for one in this form (%v)", err)
	}
	// Another process writing it meanwhile is noticed, as it always was.
	if err := os.WriteFile(path, []byte(`{"entries":{"x":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Save([]byte(`{"v":1}`)); !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("a whole write over a file another process changed: %v", err)
	}
	p = openStore(t, path)
	if err := p.Save([]byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.AppendChange([]byte(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":1}`, `{"n":1}`)
}

// Reviews two to five: a whole write of the bytes the store already had, after a change was recorded. With one
// file there is no second state: the new file has the snapshot and no lines, for every reader.
func TestAWholeWriteOfTheSameSnapshotLeavesNoChanges(t *testing.T) {
	path, p := storeWithOneChange(t)
	if err := p.Save([]byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":1}`)
	// And when it fails before the file is touched, what was recorded is still there.
	path, p = storeWithOneChange(t)
	var err error
	withWholeWrite(t, func(string, []byte, os.FileMode) error {
		return fmt.Errorf("%w: file too large", durablefile.ErrStagingFailed)
	}, func() { err = p.Save([]byte(`{"v":1}`)) })
	if err == nil {
		t.Fatal("the premise: the whole write failed")
	}
	expect(t, path, `{"v":1}`, `{"n":1}`)
	if err := p.AppendChange([]byte(`{"n":2}`)); err != nil {
		t.Fatalf("a change after a whole write that did not touch the file: %v", err)
	}
	expect(t, path, `{"v":1}`, `{"n":1}`, `{"n":2}`)
}

// What a stop in the middle of adding a line leaves is the beginning of a line. It is not read, it is not
// touched by a reader, and the next line is written in its place.
func TestTheBeginningOfAnUnfinishedLineIsNotReadAndIsWrittenOver(t *testing.T) {
	path, written := storeWithOneChange(t)
	whole := mustRead(t, path)
	line, _ := recordAfter(written.chain, "0123456789abcdef0123456789abcdef", []byte(`{"n":2}`))
	for _, n := range []int{1, 40, len(line) - 1} {
		if err := os.WriteFile(path, append(append([]byte(nil), whole...), line[:n]...), 0o600); err != nil {
			t.Fatal(err)
		}
		expect(t, path, `{"v":1}`, `{"n":1}`)
		p := openStore(t, path)
		if err := p.AppendChange([]byte(`{"n":3}`)); err != nil {
			t.Fatalf("%d bytes of an unfinished line: the next change: %v", n, err)
		}
		expect(t, path, `{"v":1}`, `{"n":1}`, `{"n":3}`)
		if err := p.AppendChange([]byte(`{"n":4}`)); err != nil {
			t.Fatal(err)
		}
		expect(t, path, `{"v":1}`, `{"n":1}`, `{"n":3}`, `{"n":4}`)
		if err := os.WriteFile(path, whole, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Damage is refused, by a start, and the file is left as it is.
func TestADamagedFileIsRefusedAndKept(t *testing.T) {
	path, p := storeWithOneChange(t)
	if err := p.AppendChange([]byte(`{"n":2}`)); err != nil {
		t.Fatal(err)
	}
	whole := mustRead(t, path)
	firstLineEnds := bytes.IndexByte(whole, '\n')
	damage := map[string]func([]byte) []byte{
		"the id in the first line":         func(b []byte) []byte { b[len(snapshotAndChangesMagic)+1] = 'z'; return b },
		"the length in the first line":     func(b []byte) []byte { return bytes.Replace(b, []byte(" 7 "), []byte(" 9 "), 1) },
		"the digest in the first line":     func(b []byte) []byte { b[firstLineEnds-1] ^= 0x01; return b },
		"the snapshot":                     func(b []byte) []byte { b[firstLineEnds+3] ^= 0x01; return b },
		"the end of the snapshot":          func(b []byte) []byte { b[firstLineEnds+8] = 'x'; return b },
		"a complete line, in its change":   func(b []byte) []byte { b[len(b)-3] ^= 0x01; return b },
		"a complete line, in its digest":   func(b []byte) []byte { b[len(b)-60] ^= 0x01; return b },
		"the first of two lines":           func(b []byte) []byte { b[firstLineEnds+1+7+1+70] ^= 0x01; return b },
		"the file cut inside the snapshot": func(b []byte) []byte { return b[:firstLineEnds+4] },
	}
	for what, change := range damage {
		damaged := change(append([]byte(nil), whole...))
		if bytes.Equal(damaged, whole) {
			t.Fatalf("%s: the test changed nothing", what)
		}
		if err := os.WriteFile(path, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		refusedAsDamaged(t, path)
		// A process that has not read it does not write it either.
		if err := NewSnapshotAndChangesFile(path).Save([]byte(`{"v":9}`)); err == nil {
			t.Fatalf("%s: a process that had not read the store wrote over it", what)
		}
		if after := mustRead(t, path); !bytes.Equal(after, damaged) {
			t.Fatalf("%s: the damaged file was changed", what)
		}
	}
}

// Reviews one, three, five and six: another process's writes are never written over, and whose file it is is
// told by its id and its length — not by a time, and not by its bytes being the same.
func TestAnotherProcesssWritesAreNotWrittenOver(t *testing.T) {
	// A change recorded by another process.
	path, a := storeWithOneChange(t)
	b := openStore(t, path)
	if err := b.AppendChange([]byte(`{"by":"b"}`)); err != nil {
		t.Fatal(err)
	}
	if err := a.Save([]byte(`{"v":2}`)); !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("a whole write over another process's change: %v", err)
	}
	if err := a.AppendChange([]byte(`{"by":"a"}`)); !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("a change after another process's change: %v", err)
	}
	expect(t, path, `{"v":1}`, `{"n":1}`, `{"by":"b"}`)

	// The whole written by another process with the very same snapshot, and a change of the same size after
	// it, with the file's time set back: the length is the same and the id is not.
	path, a = storeWithOneChange(t)
	before, _ := os.Stat(path)
	b = openStore(t, path)
	if err := b.Save([]byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := b.AppendChange([]byte(`{"n":2}`)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(path); after.Size() != before.Size() {
		t.Fatal("the premise: the other process's file is the length of the earlier one")
	}
	if err := a.Save([]byte(`{"v":5}`)); !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("the earlier writer wrote over another's file: %v", err)
	}
	if err := a.AppendChange([]byte(`{"n":9}`)); !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("the earlier writer recorded in another's file: %v", err)
	}
	expect(t, path, `{"v":1}`, `{"n":2}`)

	// The file gone.
	path, a = storeWithOneChange(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := a.Save([]byte(`{"v":2}`)); !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("a whole write where the file had been removed: %v", err)
	}
}

// Reviews three and four: a change that fails is taken back at once, and the next one is recorded.
func TestAChangeThatFailsIsTakenBackAtOnce(t *testing.T) {
	path, p := storeWithOneChange(t)
	restore := failing(1, &syncOneFile)
	err := p.AppendChange([]byte(`{"n":2,"failed":true}`))
	restore()
	if err == nil {
		t.Fatal("a change that failed was reported recorded")
	}
	expect(t, path, `{"v":1}`, `{"n":1}`)
	if err := p.AppendChange([]byte(`{"n":3}`)); err != nil {
		t.Fatalf("the next change: %v", err)
	}
	if err := p.Save([]byte(`{"v":2}`)); err != nil {
		t.Fatalf("a whole write after a failed change: %v", err)
	}
	expect(t, path, `{"v":2}`)
}

// Reviews five and six. One writer's change failed, and so did taking it back. It knows which bytes it tried to
// add and nothing else: it records nothing more, and its next whole write goes ahead only over those bytes.
func TestAChangeThatCouldNotBeTakenBackIsSettledByAWholeWriteAndOnlyOverItsOwnBytes(t *testing.T) {
	uncertain := func(t *testing.T) (string, *SnapshotAndChangesFile) {
		t.Helper()
		path, a := storeWithOneChange(t)
		restore := failing(2, &syncOneFile) // the flush of the line, and the flush of taking it back
		err := a.AppendChange([]byte(`{"x":"disabled"}`))
		restore()
		if err == nil {
			t.Fatal("a change that failed was reported recorded")
		}
		if err := a.AppendChange([]byte(`{"n":2}`)); err == nil || errors.Is(err, ErrConcurrentWriter) {
			t.Fatalf("a change after one that could not be taken back: %v", err)
		}
		return path, a
	}
	// Alone: the whole write settles it, and changes are recorded again.
	path, a := uncertain(t)
	if err := a.Save([]byte(`{"v":2}`)); err != nil {
		t.Fatalf("the whole write that settles a change not taken back: %v", err)
	}
	if err := a.AppendChange([]byte(`{"n":3}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":2}`, `{"n":3}`)

	// The line did stand after all (the cut was not made): still this process's own bytes.
	path, a = storeWithOneChange(t)
	whole := mustRead(t, path)
	restore := failing(2, &syncOneFile)
	_ = a.AppendChange([]byte(`{"x":"disabled"}`))
	restore()
	record, _ := recordAfter(a.chain, a.writer, []byte(`{"x":"disabled"}`))
	if err := os.WriteFile(path, append(append([]byte(nil), whole...), record...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Save([]byte(`{"v":2}`)); err != nil {
		t.Fatalf("the whole write over this process's own line: %v", err)
	}
	expect(t, path, `{"v":2}`)

	// Another writer recorded a change meanwhile — the same device, which a third reader confirmed. The first
	// writer's next write is refused, and the other's change stays (sixth review: it was undone on disk by the
	// first writer's change to another device).
	path, a = uncertain(t)
	b := openStore(t, path)
	if err := b.AppendChange([]byte(`{"x":"disabled-by-b"}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":1}`, `{"n":1}`, `{"x":"disabled-by-b"}`)
	if err := a.Save([]byte(`{"v":1,"y":"disabled"}`)); !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("the first writer wrote the whole over another's change: %v", err)
	}
	if err := a.AppendChange([]byte(`{"y":"disabled"}`)); err == nil {
		t.Fatal("the first writer recorded a change after another's")
	}
	expect(t, path, `{"v":1}`, `{"n":1}`, `{"x":"disabled-by-b"}`)

	// The other writer recorded the very same change. Its line carries its own mark, so it is not taken for the
	// first writer's failed one.
	path, a = uncertain(t)
	b = openStore(t, path)
	if err := b.AppendChange([]byte(`{"x":"disabled"}`)); err != nil {
		t.Fatal(err)
	}
	if err := a.Save([]byte(`{"v":1}`)); !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("the first writer took another's identical change for its own: %v", err)
	}
	expect(t, path, `{"v":1}`, `{"n":1}`, `{"x":"disabled"}`)
}

// Sixth review: the line was flushed and the close then reported an error. The process took the change for
// failed; the line stood; and every later write was refused as another writer's.
func TestAnErrorAfterTheLineWasFlushedIsSettledByAWholeWrite(t *testing.T) {
	path, p := storeWithOneChange(t)
	restore := failing(1, &closeOneFile)
	err := p.AppendChange([]byte(`{"n":2}`))
	restore()
	if err == nil {
		t.Fatal("the premise: the change reported an error")
	}
	if err := p.AppendChange([]byte(`{"n":3}`)); errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("the process was told of another writer when there was none: %v", err)
	}
	if err := p.Save([]byte(`{"v":2}`)); err != nil {
		t.Fatalf("the whole write that settles it: %v", err)
	}
	if err := p.AppendChange([]byte(`{"n":4}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":2}`, `{"n":4}`)
}

// Second and sixth reviews: the file was replaced and its directory could not be flushed. The new file is whole,
// with no lines; if a power cut undoes the rename, the earlier file is there, whole, with its lines. No reader
// has anything to remove, and nothing is recorded in the new file until its place is confirmed.
func TestAWholeWriteWhoseDirectoryWasNotFlushed(t *testing.T) {
	path, p := storeWithOneChange(t)
	earlier := mustRead(t, path)
	var err error
	withWholeWrite(t, func(path string, data []byte, perm os.FileMode) error {
		if werr := durablefile.Write(path, data, perm); werr != nil {
			return werr
		}
		return durablefile.ErrReplacedNotFlushed
	}, func() { err = p.Save([]byte(`{"v":2}`)) })
	if !errors.Is(err, ErrDurabilityUnconfirmed) {
		t.Fatalf("the unconfirmed write was reported as %v", err)
	}
	expect(t, path, `{"v":2}`) // another reader reads the new file, and removes nothing
	onlyTheStoreAndItsLock(t, path)
	sync := syncDirOfOneFile
	syncDirOfOneFile = func(string) error { return errors.New("the directory could not be flushed") }
	err = p.AppendChange([]byte(`{"n":2}`))
	syncDirOfOneFile = sync
	if err == nil {
		t.Fatal("a change was recorded in a file whose place is not confirmed")
	}
	expect(t, path, `{"v":2}`)
	if err := p.AppendChange([]byte(`{"n":2}`)); err != nil {
		t.Fatalf("a change once the directory could be flushed: %v", err)
	}
	expect(t, path, `{"v":2}`, `{"n":2}`)
	// The power cut that undoes the rename: the earlier file, whole, with its line.
	if err := os.WriteFile(path, earlier, 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":1}`, `{"n":1}`)
}

// A process stopped between putting the whole in place and flushing its directory. Every reader sees the new
// file; a power cut could still bring the earlier one back. A process that starts then flushes the directory
// before it adds its first line — once — so that the line cannot go with the file.
// Ninth review: what a start reads is flushed — the file and the directory its name is in — before it is handed
// back, because what is answered on it (an erasure found done) must not be taken away by a power cut. A store
// that cannot flush them is not read, and the records added after a read do not flush the directory again.
func TestWhatAStoreReadsIsFlushedBeforeItIsHandedBack(t *testing.T) {
	path, _ := storeWithOneChange(t)
	real, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	dirs, files := []string{}, 0
	syncDir, syncFile := syncDirOfOneFile, flushTheFileRead
	defer func() { syncDirOfOneFile, flushTheFileRead = syncDir, syncFile }()
	failDir, failFile := false, false
	syncDirOfOneFile = func(dir string) error {
		dirs = append(dirs, dir)
		if failDir {
			return errors.New("the directory could not be flushed")
		}
		return syncDir(dir)
	}
	flushTheFileRead = func(f *os.File) error {
		files++
		if failFile {
			return errors.New("the file could not be flushed")
		}
		return syncFile(f)
	}
	for _, c := range []struct {
		dir, file bool
	}{{true, false}, {false, true}} {
		failDir, failFile = c.dir, c.file
		if _, _, err := NewSnapshotAndChangesFile(path).LoadWithChanges(); err == nil {
			t.Fatalf("a store was read whose file (failed: %v) or directory (failed: %v) could not be flushed", c.file, c.dir)
		}
	}
	failDir, failFile = false, false
	dirs, files = nil, 0
	p := NewSnapshotAndChangesFile(path)
	if _, changes, err := p.LoadWithChanges(); err != nil || len(changes) != 1 {
		t.Fatalf("read %d changes, %v", len(changes), err)
	}
	if files != 1 || len(dirs) != 1 || dirs[0] != real {
		t.Fatalf("a start flushed the file %d times and the directories %v; want once each, %q", files, dirs, real)
	}
	for i := 2; i <= 4; i++ {
		if err := p.AppendChange([]byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	if len(dirs) != 1 {
		t.Fatalf("the directory was flushed again for the records added after a read: %v", dirs)
	}
	// A reader that is not the store answers nothing on what it reads, and flushes nothing.
	if _, err := ReadFileBetweenWrites(path); err != nil || files != 1 || len(dirs) != 1 {
		t.Fatalf("a reader that is not the store flushed (%d files, %v), %v", files, dirs, err)
	}
}

// A whole write whose directory could not be flushed is answered as unconfirmed, and the next record flushes the
// directory first.
func TestTheFirstLineAfterAnUnconfirmedWholeWriteConfirmsTheFilesPlace(t *testing.T) {
	path, p := storeWithOneChange(t)
	flushed := 0
	sync := syncDirOfOneFile
	defer func() { syncDirOfOneFile = sync }()
	unconfirmed := func(name string, b []byte, perm os.FileMode) error {
		if err := durablefile.Write(name, b, perm); err != nil {
			return err
		}
		return durablefile.ErrReplacedNotFlushed
	}
	var err error
	withWholeWrite(t, unconfirmed, func() { err = p.Save([]byte(`{"v":2}`)) })
	if !errors.Is(err, ErrDurabilityUnconfirmed) {
		t.Fatalf("a whole write not flushed was answered %v", err)
	}
	syncDirOfOneFile = func(dir string) error {
		flushed++
		if flushed == 1 {
			return errors.New("the directory could not be flushed")
		}
		return sync(dir)
	}
	if err := p.AppendChange([]byte(`{"n":2}`)); err == nil {
		t.Fatal("a line was added to a file whose place in its directory this process had not confirmed")
	}
	for i := 3; i <= 5; i++ {
		if err := p.AppendChange([]byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	syncDirOfOneFile = sync
	expect(t, path, `{"v":2}`, `{"n":3}`, `{"n":4}`, `{"n":5}`)
	if flushed != 2 {
		t.Fatalf("the directory was flushed %d times for three lines after an unconfirmed write; want once that failed and once that did not", flushed)
	}
}

// A file that cannot be replaced is written through in place, and changes are recorded in it as in any other.
func TestAFileThatCannotBeReplacedIsWrittenThrough(t *testing.T) {
	path, p := storeWithOneChange(t)
	cannotReplace := func(string, []byte, os.FileMode) error { return syscall.EBUSY }
	var err error
	withWholeWrite(t, cannotReplace, func() { err = p.Save([]byte(`{"v":2,"longer":"than the one before it"}`)) })
	if !errors.Is(err, ErrSavedWithoutAtomicity) || errors.Is(err, ErrDurabilityUnconfirmed) {
		t.Fatalf("a write through in place was reported as %v", err)
	}
	expect(t, path, `{"v":2,"longer":"than the one before it"}`)
	if err := p.AppendChange([]byte(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	// A shorter one: the file is cut to length.
	withWholeWrite(t, cannotReplace, func() { err = p.Save([]byte(`{}`)) })
	if !errors.Is(err, ErrSavedWithoutAtomicity) {
		t.Fatal(err)
	}
	expect(t, path, `{}`)
}

// Fourth review: a write through in place that stops part of the way. The file is never emptied first, so what
// is left is part of each — which does not check, and is refused by a start rather than read as a store never
// written. The process that left it writes it whole again when it can, and only over what it left.
func TestAWriteThroughThatStopsPartOfTheWay(t *testing.T) {
	stopAfter := func(n int) func(string, []byte, os.FileMode) error {
		return func(path string, content []byte, _ os.FileMode) error {
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			if _, err := f.WriteAt(content[:n], 0); err != nil {
				return err
			}
			return errors.New("no space left on device")
		}
	}
	cannotReplace := func(string, []byte, os.FileMode) error { return syscall.EBUSY }
	for _, n := range []int{0, 1, 60, 150, 200} {
		const earlier = `{"v":1,"entries":"enough of them that the file is longer than a first line"}`
		path, p := newStoreFile(t, earlier)
		original := writeThroughOneFile
		writeThroughOneFile = stopAfter(n)
		var err error
		withWholeWrite(t, cannotReplace, func() {
			err = p.Save([]byte(`{"v":2,"entries":"other ones, and again enough that the file is longer than a first line"}`))
		})
		writeThroughOneFile = original
		if err == nil {
			t.Fatalf("%d bytes written: the write was reported done", n)
		}
		left := mustRead(t, path)
		if len(left) == 0 {
			t.Fatalf("%d bytes written: the file was emptied", n)
		}
		// A start reads the earlier store, whole — the write got no further than bytes that say the same in
		// both, or than the id — or refuses the file. It never reads anything else, and never an empty store.
		if got, changes, lerr := NewSnapshotAndChangesFile(path).LoadWithChanges(); lerr == nil {
			if string(got) != earlier || len(changes) != 0 {
				t.Fatalf("%d bytes written: a start read %q and %d changes", n, got, len(changes))
			}
			if n >= 150 {
				t.Fatalf("%d bytes written, into the snapshot: a start read the file as whole", n)
			}
		} else if !errors.Is(lerr, ErrFileDamaged) {
			t.Fatalf("%d bytes written: a start answered %v", n, lerr)
		}
		if err := p.AppendChange([]byte(`{"n":1}`)); err == nil {
			t.Fatalf("%d bytes written: a change was recorded in a file this process left part-written", n)
		}
		// Another process's bytes there instead: not this process's to replace.
		if err := os.WriteFile(path, append(append([]byte(nil), left...), 'x'), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := p.Save([]byte(`{"v":3}`)); !errors.Is(err, ErrConcurrentWriter) {
			t.Fatalf("%d bytes written: a whole write over what somebody else left: %v", n, err)
		}
		if err := os.WriteFile(path, left, 0o600); err != nil {
			t.Fatal(err)
		}
		withWholeWrite(t, cannotReplace, func() { err = p.Save([]byte(`{"v":3}`)) })
		if !errors.Is(err, ErrSavedWithoutAtomicity) {
			t.Fatalf("%d bytes written: the whole write that puts it right: %v", n, err)
		}
		expect(t, path, `{"v":3}`)
		if err := p.AppendChange([]byte(`{"n":1}`)); err != nil {
			t.Fatal(err)
		}
		expect(t, path, `{"v":3}`, `{"n":1}`)
	}
}

// The write through in place itself: when the write fails before a byte is written — a full disk — the file is
// as it was. It used to be emptied first, and an emptied ledger is read as one never written.
func TestAWriteThroughDoesNotEmptyTheFileFirst(t *testing.T) {
	path, p := storeWithOneChange(t)
	before := mustRead(t, path)
	write := writeIntoOneFile
	writeIntoOneFile = func(*os.File, []byte, int64) (int, error) { return 0, errors.New("no space left on device") }
	var err error
	withWholeWrite(t, func(string, []byte, os.FileMode) error { return syscall.EBUSY }, func() { err = p.Save([]byte(`{"v":2}`)) })
	writeIntoOneFile = write
	if err == nil {
		t.Fatal("the premise: the write through failed")
	}
	if after := mustRead(t, path); !bytes.Equal(before, after) {
		t.Fatalf("a write through that wrote nothing left %d bytes where there were %d", len(after), len(before))
	}
	expect(t, path, `{"v":1}`, `{"n":1}`)
	// And a change that fails the same way is taken back.
	writeIntoOneFile = func(f *os.File, b []byte, at int64) (int, error) {
		n, _ := write(f, b[:len(b)/2], at)
		return n, errors.New("no space left on device")
	}
	err = p.Save([]byte(`{"v":1}`))
	if err == nil {
		err = p.AppendChange([]byte(`{"n":2,"half":"written"}`))
	}
	writeIntoOneFile = write
	if err == nil {
		t.Fatal("a change that was half written was reported recorded")
	}
	expect(t, path, `{"v":1}`)
	if err := p.AppendChange([]byte(`{"n":3}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, path, `{"v":1}`, `{"n":3}`)
}

func TestAStoreNotReadIsNotWrittenOver(t *testing.T) {
	path, _ := storeWithOneChange(t)
	if err := NewSnapshotAndChangesFile(path).Save([]byte(`{"v":9}`)); err == nil {
		t.Fatal("a process that had not read the store wrote it")
	}
	expect(t, path, `{"v":1}`, `{"n":1}`)
	// An empty file, or none, is nothing to read.
	empty := filepath.Join(t.TempDir(), "store.json")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewSnapshotAndChangesFile(empty).Save([]byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	expect(t, empty, `{"v":1}`)
}

// Seventh review, the first finding. A record was written and its flush failed; it was cut off again. A reader
// that read in between — another ledger, the list a start seeds from, a move to a shared database — read the
// change its writer reported as failed, and the move carried it into the database for good. A reader waits on
// the file the writer holds, and finds the file as the writer leaves it.
//
// Eighth review, the first finding: by WHATEVER name it reads the file. A reader given a symbolic link to the
// ledger took a lock file beside the link — another lock — and read the record its writer was taking back.
func TestAReaderWaitsForARecordToBeFlushedOrTakenBack(t *testing.T) {
	path, a := storeWithOneChange(t)
	other := t.TempDir()
	byLink := filepath.Join(other, "by-link.json")
	if err := os.Symlink(path, byLink); err != nil {
		t.Fatal(err)
	}
	byHardLink := filepath.Join(filepath.Dir(path), "by-hard-link.json")
	if err := os.Link(path, byHardLink); err != nil {
		t.Fatal(err)
	}
	inFlush, release := make(chan struct{}), make(chan struct{})
	sync := syncOneFile
	syncOneFile = func(f *os.File) error {
		select {
		case <-inFlush:
			return sync(f) // taking it back
		default:
		}
		close(inFlush)
		<-release
		return errors.New("input/output error")
	}
	defer func() { syncOneFile = sync }()
	appended := make(chan error, 1)
	go func() { appended <- a.AppendChange([]byte(`{"x":"enabled"}`)) }()
	<-inFlush
	type reading struct {
		who     string
		changes int
		err     error
	}
	read := make(chan reading, 6)
	for _, name := range []string{path, byLink, byHardLink} {
		go func() {
			raw, err := ReadFileBetweenWrites(name)
			_, changes, _, rerr := ReadSnapshotAndChanges(raw)
			read <- reading{name, len(changes), errors.Join(err, rerr)}
		}()
	}
	for _, name := range []string{path, byLink} {
		go func() {
			_, changes, err := NewSnapshotAndChangesFile(name).LoadWithChanges()
			read <- reading{"store at " + name, len(changes), err}
		}()
	}
	select {
	case r := <-read:
		t.Fatalf("%s read the file while a record stood unflushed in it: %d changes, %v", r.who, r.changes, r.err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-appended; err == nil {
		t.Fatal("the premise: the change failed")
	}
	for range 5 {
		r := <-read
		if r.err != nil || r.changes != 1 {
			t.Fatalf("%s read %d changes (%v); the change that failed was taken back, and one stands", r.who, r.changes, r.err)
		}
	}
	expect(t, path, `{"v":1}`, `{"n":1}`)
}

// A reader that waited on a file which was replaced whole meanwhile reads the file that replaced it: what it
// would have read of the old one is a whole store, but an earlier one than the name gives.
func TestAReaderThatWaitedOnAFileReplacedMeanwhileReadsTheNewOne(t *testing.T) {
	path, a := storeWithOneChange(t)
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockOpenFile(f, true)
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan string, 1)
	go func() {
		raw, err := ReadFileBetweenWrites(path)
		snapshot, changes, _, rerr := ReadSnapshotAndChanges(raw)
		read <- fmt.Sprintf("%s %d %v", snapshot, len(changes), errors.Join(err, rerr))
	}()
	select {
	case got := <-read:
		t.Fatalf("the premise: the reader waits on the file (%s)", got)
	case <-time.After(150 * time.Millisecond):
	}
	if err := a.Save([]byte(`{"v":2}`)); err != nil {
		t.Fatal(err)
	}
	unlock()
	f.Close()
	if got := <-read; got != `{"v":2} 0 <nil>` {
		t.Fatalf("a reader that waited on the replaced file read %s", got)
	}
}

// Two writers given two names of one file — the file, and a symbolic link to it — take one lock between them:
// a whole write is checked and made by one of them at a time, and the other then finds the file not as it left
// it.
func TestTwoWritersByTwoNamesTakeOneLock(t *testing.T) {
	path, a := storeWithOneChange(t)
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	b := NewSnapshotAndChangesFile(link)
	if _, _, err := b.LoadWithChanges(); err != nil {
		t.Fatal(err)
	}
	inWrite, release := make(chan struct{}), make(chan struct{})
	var paused atomic.Bool
	whole := writeWholeFile
	writeWholeFile = func(p string, data []byte, perm os.FileMode) error {
		if paused.CompareAndSwap(false, true) {
			close(inWrite)
			<-release
		}
		return whole(p, data, perm)
	}
	defer func() { writeWholeFile = whole }()
	first := make(chan error, 1)
	go func() { first <- a.Save([]byte(`{"v":"a"}`)) }()
	<-inWrite
	second := make(chan error, 1)
	go func() { second <- b.Save([]byte(`{"v":"b"}`)) }()
	select {
	case err := <-second:
		t.Fatalf("a writer by another name wrote while the first was writing (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("the second writer, after the first: %v", err)
	}
	expect(t, path, `{"v":"a"}`)
	// And a record added by one name while the other writes the whole: the record waits, and is then refused —
	// added to the file being replaced, it would have been answered and lost.
	if _, _, err := b.LoadWithChanges(); err != nil {
		t.Fatal(err)
	}
	inWrite, release = make(chan struct{}), make(chan struct{})
	paused.Store(false)
	go func() { first <- a.Save([]byte(`{"v":"a2"}`)) }()
	<-inWrite
	go func() { second <- b.AppendChange([]byte(`{"n":"b"}`)) }()
	select {
	case err := <-second:
		t.Fatalf("a record was added by another name while the whole was being written (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, ErrConcurrentWriter) {
		t.Fatalf("the record, after the whole was written: %v", err)
	}
	expect(t, path, `{"v":"a2"}`)
}

// A file written through in place — one mounted alone, which cannot be replaced — is written holding the file,
// and a reader waits for the whole of it.
func TestAReaderWaitsForAWriteThroughInPlace(t *testing.T) {
	path, a := storeWithOneChange(t)
	inWrite, release := make(chan struct{}), make(chan struct{})
	whole, write := writeWholeFile, writeIntoOneFile
	writeWholeFile = func(string, []byte, os.FileMode) error { return errors.New("device or resource busy") }
	writeIntoOneFile = func(f *os.File, b []byte, at int64) (int, error) {
		n, err := write(f, b[:len(b)/2], at)
		if err != nil {
			return n, err
		}
		close(inWrite)
		<-release
		m, err := write(f, b[len(b)/2:], at+int64(n))
		return n + m, err
	}
	defer func() { writeWholeFile, writeIntoOneFile = whole, write }()
	saved := make(chan error, 1)
	go func() { saved <- a.Save([]byte(`{"v":2}`)) }()
	<-inWrite
	read := make(chan error, 1)
	go func() {
		raw, err := ReadFileBetweenWrites(path)
		if err == nil {
			snapshot, changes, _, rerr := ReadSnapshotAndChanges(raw)
			if rerr != nil || string(snapshot) != `{"v":2}` || len(changes) != 0 {
				err = fmt.Errorf("read %q and %d changes (%v)", snapshot, len(changes), rerr)
			}
		}
		read <- err
	}()
	select {
	case err := <-read:
		t.Fatalf("a reader read the file in the middle of a write through it: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-saved; !errors.Is(err, ErrSavedWithoutAtomicity) {
		t.Fatalf("the premise: written through in place (%v)", err)
	}
	if err := <-read; err != nil {
		t.Fatal(err)
	}
}

// A reader needs nothing but to be allowed to read the file. Eighth review: a reader who could read a published
// list could not open the lock file the first reader had made, and the Edge could not start. A reader makes no
// file, and takes none beside the one it reads.
func TestAReaderNeedsNothingButToReadTheFile(t *testing.T) {
	path, _ := storeWithOneChange(t)
	whole := mustRead(t, path)
	t.Run("in a directory it may not write", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "read-only")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		inside := filepath.Join(dir, "store.json")
		if err := os.WriteFile(inside, whole, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o700)
		raw, err := ReadFileBetweenWrites(inside)
		if err != nil || !bytes.Equal(raw, whole) {
			t.Fatalf("a reader in a directory it may not write: %v", err)
		}
		if _, changes, err := NewSnapshotAndChangesFile(inside).LoadWithChanges(); err != nil || len(changes) != 1 {
			t.Fatalf("the store read from a directory it may not write: %d changes, %v", len(changes), err)
		}
		if _, err := os.Lstat(inside + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a reader made a lock file")
		}
	})
	t.Run("beside a lock file it may not open", func(t *testing.T) {
		// The writers above made the lock file already, and writing a file that exists keeps its permissions
		// (ninth review: this case was skipped for every user). They are taken away here.
		if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path+".lock", 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(path+".lock", 0o600)
		if f, err := os.Open(path + ".lock"); err == nil {
			f.Close()
			t.Skip("this user opens a file it has no permission on (root)")
		}
		raw, err := ReadFileBetweenWrites(path)
		if err != nil || !bytes.Equal(raw, whole) {
			t.Fatalf("a reader beside a lock file it may not open: %v", err)
		}
		if _, changes, err := NewSnapshotAndChangesFile(path).LoadWithChanges(); err != nil || len(changes) != 1 {
			t.Fatalf("the store read beside a lock file it may not open: %d changes, %v", len(changes), err)
		}
	})
}

// A store given a symbolic link writes the file the link leads to, and the link stays: a whole write by rename to
// the link would have put a new file in its place, and every reader by the file's own name would have gone on
// reading a store nobody wrote any more.
func TestAStoreGivenALinkWritesTheFileItLeadsTo(t *testing.T) {
	path, _ := storeWithOneChange(t)
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	p := NewSnapshotAndChangesFile(link)
	if _, _, err := p.LoadWithChanges(); err != nil {
		t.Fatal(err)
	}
	if err := p.AppendChange([]byte(`{"n":2}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.Save([]byte(`{"v":3}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.AppendChange([]byte(`{"n":4}`)); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced by a file (%v)", err)
	}
	expect(t, path, `{"v":3}`, `{"n":4}`)
	// And a link to a file not made yet makes the file, not a file in the link's place.
	target := filepath.Join(t.TempDir(), "made-later.json")
	ahead := filepath.Join(t.TempDir(), "ahead.json")
	if err := os.Symlink(target, ahead); err != nil {
		t.Fatal(err)
	}
	q := NewSnapshotAndChangesFile(ahead)
	if err := q.Save([]byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(ahead); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link to a file not made yet was replaced by a file (%v)", err)
	}
	expect(t, target, `{"v":1}`)
}

// Seventh review, the second finding. A device was disabled and the change recorded; one bit of the end of its
// record was then damaged, and the next start read the record as one whose write had not finished — and the
// device as enabled. A record whose bytes are all there and do not check is damage, the last one too. What a
// write that did not finish leaves — the beginning of a record, and zero bytes — is still the end of the store.
func TestTheLastRecordDamagedIsRefusedAndAnUnfinishedOneIsNot(t *testing.T) {
	path, p := storeWithOneChange(t)
	if err := p.AppendChange([]byte(`{"x":"disabled"}`)); err != nil {
		t.Fatal(err)
	}
	whole := mustRead(t, path)
	last, _ := recordAfter("", p.writer, []byte(`{"x":"disabled"}`))
	lastAt := len(whole) - len(last)
	damaged := map[string]func([]byte) []byte{
		"the end of the last record": func(b []byte) []byte { b[len(b)-1] ^= 0x01; return b },
		"the last record's length":   func(b []byte) []byte { b[lastAt+7] ^= 0x01; return b },
		"the last record's check":    func(b []byte) []byte { b[lastAt+12] ^= 0x01; return b },
		"bytes after the last record no record begins with": func(b []byte) []byte {
			return append(b, "broken label framing"...)
		},
		"fewer bytes than a record's length, no record's beginning": func(b []byte) []byte {
			return append(b, "zz"...)
		},
		"a record's length, then bytes no record goes on with": func(b []byte) []byte {
			next, _ := recordAfter(p.chain, p.writer, []byte(`{"n":3}`))
			return append(append(b, next[:recordSumAt]...), "not a sum"...)
		},
		"a record that does not end where its length says": func(b []byte) []byte {
			return append(b[:len(b)-1], 'x', '\n')
		},
	}
	for what, damage := range damaged {
		if err := os.WriteFile(path, damage(append([]byte(nil), whole...)), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Run(what, func(t *testing.T) { refusedAsDamaged(t, path) })
	}
	next, _ := recordAfter(p.chain, p.writer, []byte(`{"n":3}`))
	unfinished := map[string][]byte{
		"zero bytes":                             make([]byte, 4096),
		"the beginning of a record":              next[:30],
		"the beginning of a record, then zeros":  append(append([]byte(nil), next[:30]...), make([]byte, 100)...),
		"a record with zeros where its end goes": append(append([]byte(nil), next[:len(next)-4]...), 0, 0, 0, 0),
		"one hex digit":                          next[:1],
	}
	for what, after := range unfinished {
		t.Run(what, func(t *testing.T) {
			if err := os.WriteFile(path, append(append([]byte(nil), whole...), after...), 0o600); err != nil {
				t.Fatal(err)
			}
			expect(t, path, `{"v":1}`, `{"n":1}`, `{"x":"disabled"}`)
			q := openStore(t, path)
			if err := q.AppendChange([]byte(`{"n":3}`)); err != nil {
				t.Fatal(err)
			}
			expect(t, path, `{"v":1}`, `{"n":1}`, `{"x":"disabled"}`, `{"n":3}`)
		})
	}
}

// Seventh review, the third finding. A file mounted alone was written through in place, and the writer stopped
// after the new snapshot and before the file was cut to length. The old records after it checked, each on its
// own, and a start read the new snapshot with the old changes: a device allowed in neither. Each record is
// chained to the first line, so a record of an earlier snapshot does not check after a later one.
func TestARecordOfAnEarlierSnapshotIsNotReadAfterALaterOne(t *testing.T) {
	path, p := storeWithOneChange(t)
	for _, c := range []string{`{"a":"allowed"}`, `{"b":"denied"}`} {
		if err := p.AppendChange([]byte(c)); err != nil {
			t.Fatal(err)
		}
	}
	before := mustRead(t, path)
	firstLineEnds := bytes.IndexByte(before, '\n') + 1
	recordsAt := firstLineEnds + len(`{"v":1}`) + 1
	// A later snapshot of the same length, with the earlier records after it.
	later := wholeFileFor("0123456789abcdef0123456789abcdef", []byte(`{"v":2}`))
	if err := os.WriteFile(path, append(later, before[recordsAt:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	refusedAsDamaged(t, path)

	// The same through the store: the write through stops after its flush and before the cut.
	path, p = storeWithOneChange(t)
	for _, c := range []string{`{"a":"allowed"}`, `{"b":"denied"}`} {
		if err := p.AppendChange([]byte(c)); err != nil {
			t.Fatal(err)
		}
	}
	through := writeThroughOneFile
	writeThroughOneFile = func(path string, content []byte, perm os.FileMode) error {
		f, err := os.OpenFile(path, os.O_WRONLY, perm)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.WriteAt(content, 0); err != nil {
			return err
		}
		_ = f.Sync()
		return errors.New("the process stopped here")
	}
	var err error
	withWholeWrite(t, func(string, []byte, os.FileMode) error { return syscall.EBUSY }, func() { err = p.Save([]byte(`{"v":2}`)) })
	writeThroughOneFile = through
	if err == nil {
		t.Fatal("the premise: the write through stopped")
	}
	refusedAsDamaged(t, path)
}

// Seventh review: a running writer compared only the id in the first line, and recorded a change after a
// length or a digest there that had changed — answered as recorded, in a file no start could read. The same of
// the last bytes before where it ended. It finds the file as it left it, or does not write.
func TestAWriterDoesNotWriteAfterAFileNotAsItLeftIt(t *testing.T) {
	changes := map[string]func([]byte) []byte{
		"the digest in the first line": func(b []byte) []byte {
			at := bytes.IndexByte(b, '\n') - 1
			if b[at] == '0' {
				b[at] = '1'
			} else {
				b[at] = '0'
			}
			return b
		},
		"the length in the first line": func(b []byte) []byte { return bytes.Replace(b, []byte(" 7 "), []byte(" 8 "), 1) },
		"the end of the last record":   func(b []byte) []byte { b[len(b)-1] ^= 0x01; return b },
		"the last record's change":     func(b []byte) []byte { b[len(b)-3] ^= 0x01; return b },
	}
	for what, change := range changes {
		t.Run(what, func(t *testing.T) {
			path, p := storeWithOneChange(t)
			// Enough after the first line that the last bytes this process remembers do not reach back to it.
			for i := 0; i < 4; i++ {
				if err := p.AppendChange([]byte(fmt.Sprintf(`{"n":%d,"pad":"%0100d"}`, i+2, i))); err != nil {
					t.Fatal(err)
				}
			}
			if int64(len(p.first)) > p.end-int64(len(p.tail)) {
				t.Fatal("the premise: the first line is outside the last bytes remembered")
			}
			damaged := change(mustRead(t, path))
			if err := os.WriteFile(path, damaged, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := p.AppendChange([]byte(`{"n":2}`)); err == nil {
				t.Fatal("a change was recorded after a file not as this process left it")
			}
			if err := p.Save([]byte(`{"v":2}`)); !errors.Is(err, ErrConcurrentWriter) {
				t.Fatalf("the whole was written over a file not as this process left it: %v", err)
			}
			if after := mustRead(t, path); !bytes.Equal(after, damaged) {
				t.Fatal("the file was changed")
			}
		})
	}
}
