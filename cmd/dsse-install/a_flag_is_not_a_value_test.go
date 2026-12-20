package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These tests run the real main() in a child process, on the command line as typed, because what they assert is
// about main(): that it refuses before any branch acts, and that -version is answered first. A test of the guard
// alone would pass with the guard called too late, or not at all.

const (
	installerChildArgs  = "DSSE_INSTALL_TEST_CHILD_ARGS"
	installerChildStamp = "DSSE_INSTALL_TEST_CHILD_STAMP"
)

// TestInstallerChildProcess is not a test on its own: runInstaller starts this test binary again with only this
// test selected, and it runs main() as the installer would be run. A stamp stands in for what the release build
// links in with -X main.buildVersion and -X main.buildCommit.
func TestInstallerChildProcess(t *testing.T) {
	raw, ok := os.LookupEnv(installerChildArgs)
	if !ok {
		t.Skip("started by runInstaller")
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		fmt.Fprintln(os.Stderr, "child arguments:", err)
		os.Exit(99)
	}
	if stamp := os.Getenv(installerChildStamp); stamp != "" {
		buildVersion, buildCommit, _ = strings.Cut(stamp, " ")
	}
	flag.CommandLine = flag.NewFlagSet("dsse-install", flag.ExitOnError)
	os.Args = append([]string{"dsse-install"}, args...)
	main()
	os.Exit(0)
}

type installerRun struct {
	stdout, stderr string
	code           int
}

// runInstaller runs main() on args in a child process whose working directory is cwd.
func runInstaller(t *testing.T, cwd string, extraEnv []string, args ...string) installerRun {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestInstallerChildProcess$")
	cmd.Dir = cwd
	cmd.Env = append(append(os.Environ(), installerChildArgs+"="+string(encoded)), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("run the installer: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("the installer did not finish within a minute; stderr: %s", stderr.String())
	}
	return installerRun{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func entriesOf(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// TestAMisreadCommandLineIsRefusedBeforeAnythingHappens: a value-taking flag followed by another flag, and
// arguments the flag parser never reached, are refused with one line on stderr, a non-zero exit, and nothing
// written where the installer ran.
func TestAMisreadCommandLineIsRefusedBeforeAnythingHappens(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"a flag took the next flag as its value",
			[]string{"-new-backup-key", "-backup-key", "KEY"},
			`dsse-install: -new-backup-key took "-backup-key" as its value, but -backup-key is one of this installer's flags: -new-backup-key probably needs a value of its own. Nothing was done.`},
		{"spelled with two dashes",
			[]string{"-new-backup-key", "--backup-key", "KEY"},
			`-new-backup-key took "--backup-key" as its value`},
		{"spelled with an equals sign",
			[]string{"-new-backup-key", "-backup-key=KEY"},
			`-new-backup-key took "-backup-key" as its value`},
		{"the backup to restore from is a flag",
			[]string{"-restore", "-dir", "DIR", "-backup-key", "KEY"},
			`-restore took "-dir" as its value`},
		{"the directory is -version",
			[]string{"-dir", "-version", "-host", "dsse.example"},
			`-dir took "-version" as its value`},
		{"a stray word in the middle",
			[]string{"-verify", "foo", "-dir", "DIR"},
			`dsse-install: unexpected argument "foo": this installer takes no positional arguments, and flags after it would be ignored; put every flag before it or remove it. Nothing was done.`},
		{"a value given twice",
			[]string{"-new-backup-key", "KEY", "SECOND"},
			`unexpected argument "SECOND"`},
		{"flags after the end of flags",
			[]string{"-new-backup-key", "KEY", "--", "-dir", "DIR"},
			`unexpected argument "-dir"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			got := runInstaller(t, cwd, nil, tc.args...)
			if got.code == 0 {
				t.Fatalf("exit 0 for %q; stdout: %s", tc.args, got.stdout)
			}
			if !strings.Contains(got.stderr, tc.want) {
				t.Fatalf("stderr for %q:\n%s\nwant it to contain:\n%s", tc.args, got.stderr, tc.want)
			}
			if lines := strings.Split(strings.TrimRight(got.stderr, "\n"), "\n"); len(lines) != 1 {
				t.Fatalf("stderr is %d lines, want one: %q", len(lines), got.stderr)
			}
			if got.stdout != "" {
				t.Fatalf("a refused command printed to stdout: %q", got.stdout)
			}
			if names := entriesOf(t, cwd); len(names) != 0 {
				t.Fatalf("a refused command wrote %q", names)
			}
		})
	}
}

// TestAMisreadCommandLineAsksNothingOfTheNetwork: a command that would reach a control plane is refused before it
// connects, when one of its flags took another flag as its value.
func TestAMisreadCommandLineAsksNothingOfTheNetwork(t *testing.T) {
	deployment := t.TempDir()
	if err := run(deployment, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var connections atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			conn.Close()
		}
	}()
	controlPlane := "https://" + listener.Addr().String()

	// The token was left out, so -admin-token took -console.
	got := runInstaller(t, t.TempDir(), nil,
		"-who-depends", "-dir", deployment, "-control-plane", controlPlane, "-admin-token", "-console")
	if got.code == 0 || !strings.Contains(got.stderr, `-admin-token took "-console" as its value`) {
		t.Fatalf("exit %d, stderr: %s", got.code, got.stderr)
	}
	if n := connections.Load(); n != 0 {
		t.Fatalf("the refused command connected to the control plane %d time(s)", n)
	}
}

// TestTheInstallerSaysWhichBuildItIs: -version prints the build on one line and exits 0 before anything else,
// including the environment check and the command-line checks.
func TestTheInstallerSaysWhichBuildItIs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stamp string
		env   []string
		args  []string
		want  string
	}{
		{"unstamped", "", nil, []string{"-version"}, "dsse-install 0.0.0-dev (commit unknown, built unknown, "},
		{"stamped", "0.5.1 1a2b3c4d5", nil, []string{"-version"}, "dsse-install 0.5.1 (commit 1a2b3c4d5, built unknown, "},
		{"two dashes", "0.5.1 1a2b3c4d5", nil, []string{"--version"}, "dsse-install 0.5.1 (commit 1a2b3c4d5, "},
		{"before the rest of the command line", "0.5.1 1a2b3c4d5", nil,
			[]string{"-version", "-new-backup-key", "-backup-key", "KEY"}, "dsse-install 0.5.1 (commit 1a2b3c4d5, "},
		{"before the environment is checked", "0.5.1 1a2b3c4d5", []string{"DSSE_ENROL_BURST=0.5"},
			[]string{"-version"}, "dsse-install 0.5.1 (commit 1a2b3c4d5, "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			env := tc.env
			if tc.stamp != "" {
				env = append(env, installerChildStamp+"="+tc.stamp)
			}
			got := runInstaller(t, cwd, env, tc.args...)
			if got.code != 0 {
				t.Fatalf("exit %d; stderr: %s", got.code, got.stderr)
			}
			if !strings.HasPrefix(got.stdout, tc.want) || strings.Count(got.stdout, "\n") != 1 {
				t.Fatalf("stdout %q, want one line starting %q", got.stdout, tc.want)
			}
			if got.stderr != "" {
				t.Fatalf("stderr: %q", got.stderr)
			}
			if names := entriesOf(t, cwd); len(names) != 0 {
				t.Fatalf("-version wrote %q", names)
			}
		})
	}
}

// TestACommandLineReadAsWrittenStillRuns: the checks refuse nothing that was typed correctly, including a value
// that begins with "-" but is not one of the installer's flags.
func TestACommandLineReadAsWrittenStillRuns(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		file string
	}{
		{"a value after its flag", []string{"-new-backup-key", "KEY"}, "KEY"},
		{"a value joined to its flag", []string{"-new-backup-key=KEY"}, "KEY"},
		{"a value that starts with a dash", []string{"-new-backup-key", "-not-a-flag.key"}, "-not-a-flag.key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			got := runInstaller(t, cwd, nil, tc.args...)
			if got.code != 0 {
				t.Fatalf("exit %d for %q; stderr: %s", got.code, tc.args, got.stderr)
			}
			if !strings.Contains(got.stdout, "wrote a backup key to "+tc.file+".") {
				t.Fatalf("stdout: %q", got.stdout)
			}
			if _, err := readBackupKey(filepath.Join(cwd, tc.file)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestTheCommandLineChecks covers the cases main() is not walked through above, against a flag set with every
// kind of flag the installer defines.
func TestTheCommandLineChecks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		refused string // "" when the command line must be accepted
	}{
		{"flags and values", []string{"-dir", "/srv/dsse", "-verify", "-years", "5", "-setup-timeout", "1m"}, ""},
		{"a password that starts with a dash", []string{"-admin-password", "-s3cret-", "-dir", "d"}, ""},
		{"a lone dash", []string{"-organization", "-"}, ""},
		{"a negative number", []string{"-years", "-5", "-dir", "d"}, ""},
		{"a boolean between values", []string{"-dir", "d", "-force", "-host", "h"}, ""},
		{"nothing at all", nil, ""},
		{"a string flag took a string flag", []string{"-dir", "-host", "h"}, `-dir took "-host" as its value`},
		{"a string flag took a boolean flag", []string{"-dir", "-force"}, `-dir took "-force" as its value`},
		{"a string flag took -h", []string{"-dir", "-h"}, `-dir took "-h" as its value`},
		{"a string flag took -help", []string{"-dir", "--help"}, `-dir took "--help" as its value`},
		{"what follows an equals sign is not repeated", []string{"-admin-password", "-dir=hunter2"}, `-admin-password took "-dir" as its value`},
		{"a word before the flags", []string{"install", "-dir", "d"}, `unexpected argument "install"`},
		{"a word after the flags", []string{"-dir", "d", "extra"}, `unexpected argument "extra"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("dsse-install", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			fs.String("dir", "", "")
			fs.String("host", "", "")
			fs.String("organization", "", "")
			fs.String("admin-password", "", "")
			fs.Bool("verify", false, "")
			fs.Bool("force", false, "")
			fs.Int("years", 10, "")
			fs.Duration("setup-timeout", time.Minute, "")
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("parse %q: %v", tc.args, err)
			}
			err := refuseMisreadCommandLine(fs)
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("%q refused: %v", tc.args, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.refused) {
				t.Fatalf("%q: got %v, want an error containing %q", tc.args, err, tc.refused)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("the refusal repeated what followed the equals sign: %v", err)
			}
		})
	}
}

// TestTheReleaseBuildsStampTheInstaller: the variables -version prints are filled in by the release builds only
// while those builds pass -X main.buildVersion and -X main.buildCommit to this binary; a stamp the linker drops
// for want of a variable, or never receives, is silent.
func TestTheReleaseBuildsStampTheInstaller(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	stamp := read("scripts/build_stamp.sh")
	release := read("scripts/build_installer_release.sh")
	image := read("deploy/Dockerfile")
	for _, x := range []string{"-X main.buildVersion=", "-X main.buildCommit="} {
		if !strings.Contains(stamp, x) {
			t.Errorf("scripts/build_stamp.sh no longer emits %s", x)
		}
		if !strings.Contains(image, x) {
			t.Errorf("deploy/Dockerfile no longer passes %s", x)
		}
	}
	if !strings.Contains(release, `stamp="$(sh "$root/scripts/build_stamp.sh")"`) || !strings.Contains(release, `-ldflags "$stamp" -o "$out/$name" ./cmd/dsse-install`) {
		t.Error("scripts/build_installer_release.sh no longer stamps dsse-install with scripts/build_stamp.sh")
	}
	if !strings.Contains(image, `go build -trimpath -ldflags "$LD" -o /out/dsse-install ./cmd/dsse-install`) {
		t.Error("deploy/Dockerfile no longer stamps dsse-install")
	}
}
