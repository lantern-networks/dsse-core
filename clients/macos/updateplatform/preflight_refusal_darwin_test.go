//go:build darwin

package updateplatform

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// refusalFixture puts a matching record where the platform reads it, under a test data root, and makes the test's
// own user the trusted owner — a test cannot create root's files. It returns the record's path.
func refusalFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Cleanup(SetDataRootForTest(root))
	previous := preflightRefusalOwner
	preflightRefusalOwner = uint32(os.Getuid())
	t.Cleanup(func() { preflightRefusalOwner = previous })
	dir := filepath.Join(root, "update")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := PreflightRefusalPath()
	if filepath.Dir(file) != dir {
		t.Fatalf("the record is at %s, not beside the journal in %s", file, dir)
	}
	if err := os.WriteFile(file, refusalJSON(testTarget, RefusalPFMainRuleset, refusalSince.Add(time.Second)), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

const testTarget = "0.5.2+20261210"

func believed(t *testing.T) bool {
	t.Helper()
	code, ok := (&Platform{}).PreflightRefusal(testTarget, refusalSince)
	if ok && code != RefusalPFMainRuleset {
		t.Fatalf("believed with code %q", code)
	}
	return ok
}

func chmod(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// Believed only from the trusted owner, in a directory and a file nobody else may write, read as a plain file and
// not through a link — and still only for the attempt it names.
func TestARefusalRecordIsBelievedOnlyFromRoot(t *testing.T) {
	file := refusalFixture(t)
	if !believed(t) {
		t.Fatal("a record the trusted owner wrote, 0600 in a 0700 directory, was not believed")
	}
	// The read-only mode the installer could also leave is no reason to doubt it.
	chmod(t, file, 0o400)
	if !believed(t) {
		t.Fatal("a 0400 record was not believed")
	}
	chmod(t, file, 0o600)

	// Not the trusted owner: the file and its directory belong to someone else.
	preflightRefusalOwner = uint32(os.Getuid()) + 1
	if believed(t) {
		t.Fatal("a record owned by someone other than root was believed")
	}
	preflightRefusalOwner = uint32(os.Getuid())

	dir := filepath.Dir(file)
	for name, c := range map[string]struct {
		path string
		mode os.FileMode
	}{
		"a group-writable record":       {file, 0o620},
		"a record anyone may write":     {file, 0o602},
		"a group-writable directory":    {dir, 0o770},
		"a directory anyone may write":  {dir, 0o703},
		"a directory anyone may change": {dir, 0o777},
	} {
		previous := os.FileMode(0o600)
		if c.path == dir {
			previous = 0o700
		}
		chmod(t, c.path, c.mode)
		if believed(t) {
			t.Errorf("%s was believed", name)
		}
		chmod(t, c.path, previous)
	}
	if !believed(t) {
		t.Fatal("the fixture no longer matches after the mode cases; the cases above prove nothing")
	}

	// A link to a record that would be believed is not one.
	elsewhere := filepath.Join(dir, "elsewhere.json")
	if err := os.Rename(file, elsewhere); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, file); err != nil {
		t.Fatal(err)
	}
	if believed(t) {
		t.Fatal("a record reached through a link was believed")
	}
	os.Remove(file)
	// Nor is a directory under its name, nor a record too large to be one.
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if believed(t) {
		t.Fatal("a directory under the record's name was believed")
	}
	os.Remove(file)
	big := append(refusalJSON(testTarget, RefusalPFMainRuleset, refusalSince), make([]byte, maxPreflightRefusalBytes)...)
	if err := os.WriteFile(file, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if believed(t) {
		t.Fatal("an oversized record was believed")
	}
}

// The platform binds the record to the attempt as well: another release, or a time before the hand-over.
func TestTheRecordOnDiskMustNameThisAttempt(t *testing.T) {
	file := refusalFixture(t)
	p := &Platform{}
	if _, ok := p.PreflightRefusal("0.5.3+20261210", refusalSince); ok {
		t.Fatal("a record of another release was believed")
	}
	if _, ok := p.PreflightRefusal(testTarget, refusalSince.Add(time.Minute)); ok {
		t.Fatal("a record older than the hand-over was believed")
	}
	if _, ok := p.PreflightRefusal(testTarget, refusalSince); !ok {
		t.Fatal("the fixture is not believed for its own attempt; the cases above prove nothing")
	}
	// No record is no refusal.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.PreflightRefusal(testTarget, refusalSince); ok {
		t.Fatal("believed a record that is not there")
	}
}

// Clearing removes the record, and a record already gone is not an error.
func TestClearingTheRefusalRecord(t *testing.T) {
	file := refusalFixture(t)
	p := &Platform{}
	if err := p.ClearPreflightRefusal(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("the record is still there (%v)", err)
	}
	if err := p.ClearPreflightRefusal(); err != nil {
		t.Fatalf("clearing a record already gone: %v", err)
	}
}
