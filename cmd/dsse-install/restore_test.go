package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type restoreFake struct {
	calls      []string
	restored   []byte
	recordSQL  string
	volumes    string
	reminted   bool
	unfinished string
	// published counts the times the revocation lists were published; publishErr is what publishing answers.
	published  int
	publishErr error
}

func (f *restoreFake) deps() restoreDeps {
	return restoreDeps{
		run: func(_ context.Context, dir string, stdin io.Reader, stdout, _ io.Writer, args ...string) error {
			call := strings.Join(args, " ")
			f.calls = append(f.calls, call)
			switch {
			case isComposeConfig(args):
				_, _ = io.WriteString(stdout, fakeResolvedCompose(dir))
			case strings.HasPrefix(call, "volume ls"):
				_, _ = io.WriteString(stdout, f.volumes)
			case strings.Contains(call, " ps -a "):
				_, _ = io.WriteString(stdout, "exited 0\n")
			case strings.Contains(call, " pg_restore "):
				f.restored, _ = io.ReadAll(stdin)
			case strings.Contains(call, "INSERT INTO deployment_restores"):
				f.recordSQL = args[len(args)-1]
			case strings.Contains(call, "completed_at IS NULL"):
				unfinished := f.unfinished
				if unfinished == "" {
					unfinished = "0"
				}
				_, _ = io.WriteString(stdout, unfinished+"\n")
			}
			return nil
		},
		now:          time.Now,
		pause:        func(context.Context, time.Duration) {},
		newID:        func() string { return "restore-test" },
		remint:       func(context.Context, string) error { f.reminted = true; return nil },
		capabilities: fakeImageCapabilities,
		publishRevocationLists: func(_ context.Context, _ string, plan *Plan, out io.Writer) error {
			f.calls = append(f.calls, "PUBLISH revocation lists")
			f.published++
			if f.publishErr != nil {
				_, _ = io.WriteString(out, "sudo: a password is required\n")
			}
			return f.publishErr
		},
	}
}

// A backup made by -backup, for -restore to read.
func backupForRestoreTest(t *testing.T) (*backupFixture, string) {
	t.Helper()
	f := newBackupFixture(t)
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP-the-database-at-the-backup", nil), &stdout, &stderr); code != 0 {
		t.Fatalf("backup: %s", stderr.String())
	}
	return f, filepath.Join(t.TempDir(), "restored")
}

func TestARestorePutsTheDeploymentBackInOrder(t *testing.T) {
	f, into := backupForRestoreTest(t)
	fake := &restoreFake{}
	var stdout, stderr bytes.Buffer
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, fake.deps(), &stdout, &stderr); code != 0 {
		t.Fatalf("restore failed: %s\n%s", stderr.String(), stdout.String())
	}
	for name, want := range map[string]string{"deployment.env": "PG_PASSWORD=x\nDSSE_IMAGE=dsse:restore-aware\n", "authority/root.key": "root", "authority/issued/b/node.crt": "cert"} {
		got, err := os.ReadFile(filepath.Join(into, name))
		if err != nil || string(got) != want {
			t.Fatalf("%s was not put back: %v", name, err)
		}
		if info, _ := os.Stat(filepath.Join(into, name)); info.Mode().Perm() != 0o600 {
			t.Fatalf("%s came back as %v", name, info.Mode())
		}
	}
	if string(fake.restored) != "PGDMP-the-database-at-the-backup" {
		t.Fatalf("the database was put back from %q", fake.restored)
	}
	if !strings.Contains(fake.recordSQL, "'restore-test'") || !strings.Contains(fake.recordSQL, "2026-12-01T03:00:00Z") || !strings.Contains(fake.recordSQL, "OWNER TO dsse") {
		t.Fatalf("the restore was recorded as %q", fake.recordSQL)
	}
	// The order is the point: nothing serves from the database before it is the backup's and recorded.
	order := []string{"volume ls", "up -d dsse-postgres-init", " ps -a ", " pg_restore ", "INSERT INTO deployment_restores", "--env-file deployment.env up -d", "completed_at IS NULL"}
	at := 0
	for _, call := range fake.calls {
		if at < len(order) && strings.Contains(call, order[at]) {
			at++
		}
		if strings.HasSuffix(call, "up -d") && at < 6 {
			t.Fatalf("everything was started before the database was put back and recorded: %v", fake.calls)
		}
	}
	if at != len(order) {
		t.Fatalf("steps out of order or missing (reached %d): %v", at, fake.calls)
	}
	if !fake.reminted {
		t.Fatal("the installer's credentials were not made again")
	}
}

func TestARestoreChangesNothingWhereItWouldBeWrong(t *testing.T) {
	f, into := backupForRestoreTest(t)
	var stdout, stderr bytes.Buffer

	// Volumes of an earlier deployment would be used instead of the backup.
	fake := &restoreFake{volumes: "dsse_pg-a\n"}
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, fake.deps(), &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "dsse_pg-a") {
		t.Fatalf("a restore went ahead over an earlier deployment's volumes: %s", stderr.String())
	}
	if _, err := os.Stat(into); !os.IsNotExist(err) {
		t.Fatal("a refused restore wrote files")
	}

	// A directory that already holds something.
	if err := os.MkdirAll(into, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(into, "notes-of-the-earlier-deployment"), []byte("the earlier one"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake = &restoreFake{}
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, fake.deps(), &stdout, &stderr); code == 0 {
		t.Fatal("a restore went ahead into a directory that holds something")
	}
	if _, err := os.Stat(filepath.Join(into, "deployment.env")); !os.IsNotExist(err) {
		t.Fatal("a refused restore wrote files beside what was there")
	}

	// A backup that was altered is refused before anything is asked of Docker.
	raw, _ := os.ReadFile(f.out)
	raw[len(raw)-40] ^= 1
	altered := filepath.Join(t.TempDir(), "altered.backup")
	if err := os.WriteFile(altered, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fake = &restoreFake{}
	empty := filepath.Join(t.TempDir(), "empty")
	if code := runRestore(restoreInput{Backup: altered, KeyFile: f.keyPath, Dir: empty}, fake.deps(), &stdout, &stderr); code == 0 {
		t.Fatal("an altered backup was restored")
	}
	if len(fake.calls) != 0 {
		t.Fatalf("an altered backup reached Docker: %v", fake.calls)
	}
}

func TestARestoreOfSeveralMachinesStopsForThemToJoin(t *testing.T) {
	f, into := backupForRestoreTest(t)
	plan, err := os.ReadFile("../../docs/plans/three-regions.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, installPlanFile), plan, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.out); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	fake := &restoreFake{}
	stdout.Reset()
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, fake.deps(), &stdout, &stderr); code != 0 {
		t.Fatalf("%s", stderr.String())
	}
	if _, err := LoadPlan(filepath.Join(into, installPlanFile)); err != nil {
		t.Fatalf("the plan that came back does not load: %v", err)
	}
	if fake.reminted || !strings.Contains(stdout.String(), "-restore-finish") {
		t.Fatalf("a deployment of several machines was finished before they joined:\n%s", stdout.String())
	}
}
