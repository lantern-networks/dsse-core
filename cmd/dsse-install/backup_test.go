package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type backupFixture struct {
	dir, keyPath, out string
	key               []byte
	dumped, recorded  []string
	recordErr         error
}

func newBackupFixture(t *testing.T) *backupFixture {
	t.Helper()
	f := &backupFixture{dir: t.TempDir()}
	for name, body := range map[string]string{
		"deployment.env": "PG_PASSWORD=x\nDSSE_IMAGE=dsse:restore-aware\n", "authority/root.key": "root", "authority/deployment-crl-ledger.json": "{}", "authority/issued/b/node.crt": "cert",
		"install-plan.json": "{}", "transport.key": "k",
		"agent-update-signing.pub": "pin", "authority/agent-update-signing.key": "key",
	} {
		p := filepath.Join(f.dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(f.dir, "a-link")); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	f.keyPath, f.out = filepath.Join(outside, "backup.key"), filepath.Join(outside, "deployment.backup")
	if err := writeNewBackupKey(f.keyPath); err != nil {
		t.Fatal(err)
	}
	f.key, _ = readBackupKey(f.keyPath)
	return f
}

func (f *backupFixture) deps(dump string, dumpErr error) backupDeps {
	return backupDeps{
		project:      func(context.Context, string) (string, error) { return "dsse", nil },
		now:          func() time.Time { return time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC) },
		capabilities: fakeImageCapabilities,
		run: func(_ context.Context, dir string, stdout, _ io.Writer, args ...string) error {
			if isComposeConfig(args) {
				_, err := io.WriteString(stdout, fakeResolvedCompose(dir))
				return err
			}
			if strings.Contains(strings.Join(args, " "), "deployment_backup") {
				if _, err := os.Stat(f.out); err != nil {
					return errors.New("recorded before the file was there")
				}
				f.recorded = args
				return f.recordErr
			}
			f.dumped = args
			if _, err := io.WriteString(stdout, dump); err != nil {
				return err
			}
			return dumpErr
		},
	}
}

func readBackupForTest(t *testing.T, path string, key []byte) map[string][]byte {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	r, err := newSealedBackupReader(file, key)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string][]byte{}
	if err := readBackupArchive(r, func(name string, _ uint32, er io.Reader) error {
		body, err := io.ReadAll(er)
		entries[name] = body
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestABackupHoldsTheDatabaseAndEveryFileOfTheDeployment(t *testing.T) {
	f := newBackupFixture(t)
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP-the-database", nil), &stdout, &stderr); code != 0 {
		t.Fatalf("backup failed: %s", stderr.String())
	}
	if got := strings.Join(f.dumped, " "); !strings.Contains(got, "exec -T -u postgres dsse-postgres-a pg_dump --format=custom --dbname=dsse") || !strings.Contains(got, "-p dsse") {
		t.Fatalf("the database was dumped with %q", got)
	}
	info, err := os.Stat(f.out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the backup is not readable by its owner only: %v", err)
	}
	entries := readBackupForTest(t, f.out, f.key)
	var manifest backupManifest
	if err := json.Unmarshal(entries[backupManifestEntry], &manifest); err != nil || manifest.Format != 1 || manifest.Files != 8 ||
		!manifest.BackupTakenAt.Equal(time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("manifest %s (%v)", entries[backupManifestEntry], err)
	}
	if string(entries[backupDatabaseEntry]) != "PGDMP-the-database" {
		t.Fatal("the database is not in the backup")
	}
	for _, name := range []string{"deployment.env", "authority/root.key", "authority/issued/b/node.crt", "install-plan.json", "transport.key"} {
		if _, ok := entries[backupFilesPrefix+name]; !ok {
			t.Fatalf("%s is not in the backup", name)
		}
	}
	if _, ok := entries[backupFilesPrefix+"a-link"]; ok {
		t.Fatal("a link was followed into the backup")
	}
	// The file is not plain: nothing of the deployment reads in it.
	raw, _ := os.ReadFile(f.out)
	if bytes.Contains(raw, []byte("PGDMP")) || bytes.Contains(raw, []byte("PG_PASSWORD")) {
		t.Fatal("the backup is readable without its key")
	}
}

// The time is written to the member that takes writes, once the backup is whole. A backup whose time could not be
// written is still a backup, and says what the Console will not show.
func TestABackupRecordsItsTimeForTheConsole(t *testing.T) {
	f := newBackupFixture(t)
	env := filepath.Join(f.dir, "deployment.env")
	if err := os.WriteFile(env, []byte("DSSE_IMAGE=dsse:restore-aware\nDSSE_PG_HOSTS='dsse-postgres-a:5432,10.0.0.2:5432'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("backup: %d %s", code, stderr.String())
	}
	got := strings.Join(f.recorded, " ")
	for _, want := range []string{"exec -T -u postgres dsse-postgres-a",
		"postgres://postgres@dsse-postgres-a:5432,10.0.0.2:5432/dsse?target_session_attrs=read-write", "'2026-12-01T03:00:00Z'"} {
		if !strings.Contains(got, want) {
			t.Errorf("recorded with %q, without %q", got, want)
		}
	}
	f.out += ".second"
	f.recordErr = errors.New("no member takes writes")
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code != 0 {
		t.Fatal("a whole backup was called a failure")
	}
	if _, err := os.Stat(f.out); err != nil || !strings.Contains(stderr.String(), "the backup is complete, but its time could not be recorded") {
		t.Fatalf("%v, %s", err, stderr.String())
	}
	f.recorded, f.out = nil, f.out+".third"
	if runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PG", errors.New("lost")), &stdout, &stderr); f.recorded != nil {
		t.Fatal("a backup that failed was recorded")
	}
}

func TestABackupThatCannotBeCompletedLeavesNoFile(t *testing.T) {
	f := newBackupFixture(t)
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP-partial", errors.New("pg_dump: connection lost")), &stdout, &stderr); code == 0 {
		t.Fatal("a failed dump was reported as a backup")
	}
	if _, err := os.Stat(f.out); !os.IsNotExist(err) {
		t.Fatal("a failed backup left a file that reads as a backup")
	}
}

func TestABackupIsKeptApartFromTheDeployment(t *testing.T) {
	f := newBackupFixture(t)
	var stdout, stderr bytes.Buffer
	inside := filepath.Join(f.dir, "backup.key")
	if err := writeNewBackupKey(inside); err != nil {
		t.Fatal(err)
	}
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: inside, Out: f.out}, f.deps("x", nil), &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "outside") {
		t.Fatalf("a key inside the deployment was used: %s", stderr.String())
	}
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: filepath.Join(f.dir, "b")}, f.deps("x", nil), &stdout, &stderr); code == 0 {
		t.Fatal("a backup was written inside the deployment")
	}
	if err := os.WriteFile(f.out, []byte("an earlier backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("x", nil), &stdout, &stderr); code == 0 {
		t.Fatal("an existing file was written over")
	}
	if raw, _ := os.ReadFile(f.out); string(raw) != "an earlier backup" {
		t.Fatal("an existing file was changed")
	}
}

// fakeImageCapabilities answers for the images the tests name: one whose control plane closes a restored
// database, and one (an earlier release's) whose binary does not know the question.
func fakeImageCapabilities(_ context.Context, image, binary string, _ bool) (string, error) {
	if image == "dsse:restore-aware" && binary == "/usr/local/bin/dsse-edge" {
		return "closes-a-restored-database\n", nil
	}
	return "flag provided but not defined: -capabilities\n", errors.New("exit status 2")
}
