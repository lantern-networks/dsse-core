//go:build !windows

package durablefile

import (
	"os"
	"path/filepath"
	"testing"
)

// Ninth review of 2026-11-19: a path with a link to a directory and ".." after it. The system puts "x" in the
// directory above the one the link leads to; the write made its temporary file in the directory the link stands
// in, renamed it across, and flushed the directory the file had left — the replace was answered as durable with
// its own directory never flushed.
func TestAWriteThroughALinkAndUpFlushesTheDirectoryItLandsIn(t *testing.T) {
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
	// Nothing may be made in the directory the link stands in, so a temporary file made there fails the write.
	if err := os.Chmod(filepath.Join(root, "a"), 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(root, "a"), 0o700)
	if f, err := os.CreateTemp(filepath.Join(root, "a"), "probe"); err == nil {
		f.Close()
		os.Remove(f.Name())
		t.Skip("this user writes in a directory it has no permission on (root)")
	}
	var flushed []string
	sync := syncDirOfReplace
	defer func() { syncDirOfReplace = sync }()
	syncDirOfReplace = func(dir string) error {
		flushed = append(flushed, dir)
		return sync(dir)
	}
	if err := Write(root+"/a/link/../x.json", []byte("written"), 0o600); err != nil {
		t.Fatalf("a write by a path through a link and up: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(root, "b", "x.json")); err != nil || string(got) != "written" {
		t.Fatalf("the file is not where the system opens the path: %q %v", got, err)
	}
	want, _ := os.Stat(filepath.Join(root, "b"))
	if len(flushed) != 1 {
		t.Fatalf("flushed %v; want the directory the file landed in, once", flushed)
	}
	if got, err := os.Stat(flushed[0]); err != nil || !os.SameFile(got, want) {
		t.Fatalf("flushed %q, not the directory the file landed in", flushed[0])
	}
}

func TestTheDirectoryOfAPathIsAsWritten(t *testing.T) {
	for path, want := range map[string]string{
		"x":         ".",
		"/x":        "/",
		"a/x":       "a/",
		"a/l/../x":  "a/l/../",
		"a/l/../":   "a/l/../",
		"/a/./b//x": "/a/./b//",
		"../x":      "../",
	} {
		if got := DirAsWritten(path); got != want {
			t.Errorf("DirAsWritten(%q) = %q; want %q", path, got, want)
		}
	}
}
