//go:build !windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The services read some of the deployment's files under other users: the permissions come back as they were,
// directories included, whatever the umask of the process restoring them.
func TestARestorePutsPermissionsBackWhateverTheUmask(t *testing.T) {
	f := newBackupFixture(t)
	initDir := filepath.Join(f.dir, "clickhouse-init")
	if err := os.MkdirAll(initDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(initDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(initDir, "init.sql"), []byte("select 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(initDir, "init.sql"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	into := filepath.Join(t.TempDir(), "restored")
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, (&restoreFake{}).deps(), &stdout, &stderr); code != 0 {
		t.Fatalf("%s", stderr.String())
	}
	for path, want := range map[string]os.FileMode{
		into: 0o755, filepath.Join(into, "clickhouse-init"): 0o755, filepath.Join(into, "clickhouse-init", "init.sql"): 0o644,
		filepath.Join(into, "authority", "root.key"): 0o600, filepath.Join(into, "authority"): 0o700,
	} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s came back as %v (%v), want %v", path, info.Mode().Perm(), err, want)
		}
	}
}
