//go:build windows

package failclosedhold

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ntPathOf turns C:\... into \Device\HarddiskVolumeN\... (the form WFP reports as ALE_APP_ID).
func ntPathOf(t *testing.T, p string) string {
	t.Helper()
	vol := filepath.VolumeName(p)
	buf := make([]uint16, 512)
	n, err := windows.QueryDosDevice(windows.StringToUTF16Ptr(vol), &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Fatalf("QueryDosDevice(%s): %v", vol, err)
	}
	return windows.UTF16ToString(buf[:n]) + p[len(vol):]
}

func TestTheBlobIsWhatWFPComputesForTheFile(t *testing.T) {
	p := filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe")
	id, free, err := appIDFor(p)
	if err != nil {
		t.Fatal(err)
	}
	defer free()
	want := unsafe.Slice((*uint16)(unsafe.Pointer(id.data)), id.size/2)
	got := AppIDBlob(ntPathOf(t, strings.ToUpper(p[:1])+p[1:]))
	if string(windows.UTF16ToString(got)) != windows.UTF16ToString(want) || len(got) != len(want) {
		t.Fatalf("blob %q (%d), WFP says %q (%d)", windows.UTF16ToString(got), len(got), windows.UTF16ToString(want), len(want))
	}
}

// TestABlockedPathCannotConnect blocks a copy of curl by its NT path and connects to a TEST-NET address that never
// answers: blocked, the connect is refused at once; unblocked, it waits until its timeout. The block goes with the
// session. Opt-in: DSSE_APPBLOCK_LIVETEST=1, elevated.
func TestABlockedPathCannotConnect(t *testing.T) {
	if os.Getenv("DSSE_APPBLOCK_LIVETEST") != "1" {
		t.Skip("set DSSE_APPBLOCK_LIVETEST=1 to add WFP filters on this PC")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "dsse-appblock-probe.exe")
	b, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	probe := func() (int, time.Duration) {
		start := time.Now()
		err := exec.Command(p, "-sS", "--connect-timeout", "3", "http://192.0.2.1:9/").Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), time.Since(start)
		}
		return 0, time.Since(start)
	}
	nt := ntPathOf(t, p)
	bl := NewAppBlocker(false)
	defer bl.Close()
	if err := bl.Block(nt); err != nil {
		t.Fatal(err)
	}
	if err := bl.Block(nt); err != nil {
		t.Fatalf("a second block of the same path: %v", err)
	}
	if code, d := probe(); code != 7 || d > 2*time.Second {
		t.Fatalf("blocked: curl exit %d after %v, want 7 (refused) at once", code, d)
	}
	if err := bl.Unblock(nt); err != nil {
		t.Fatal(err)
	}
	if code, d := probe(); code != 28 {
		t.Fatalf("unblocked: curl exit %d after %v, want 28 (timed out: it left)", code, d)
	}
	if err := bl.Block(nt); err != nil {
		t.Fatal(err)
	}
	if err := bl.Close(); err != nil {
		t.Fatal(err)
	}
	if code, _ := probe(); code != 28 {
		t.Fatalf("after Close the block must be gone: curl exit %d", code)
	}
}

// wfpMatches is how WFP reads one row's condition for a classification with these flags.
func wfpMatches(r appBlockRow, flags uint32) bool {
	switch r.flagsMatch {
	case fwpMatchFlagsNoneSet:
		return flags&fwpConditionFlagReauth == 0
	case fwpMatchFlagsAllSet:
		return flags&fwpConditionFlagReauth != 0
	}
	return true
}

// R4-1 addendum 2: a block stops new connections only. Adding or deleting it re-authorizes the connections that
// are open; those carry on. (A new connection another callout pended also completes as a re-authorization; a
// userspace filter cannot tell it apart: see AppBlocker.)
func TestABlockMatchesOnlyNewConnections(t *testing.T) {
	cases := []struct {
		name    string
		flags   uint32
		blocked bool
	}{
		{"a new connection", 0, true},
		{"a new loopback connection", 0x1, true},
		{"an open connection, re-authorized (the block was just added or deleted)", fwpConditionFlagReauth, false},
		{"an open loopback connection, re-authorized", fwpConditionFlagReauth | 0x1, false},
	}
	for _, c := range cases {
		for _, fam := range []GUID{LayerALEAuthConnectV4, LayerALEAuthConnectV6} {
			blocked := false
			for _, r := range AppBlockRows {
				if r.layer == fam && wfpMatches(r, c.flags) {
					blocked = true
				}
			}
			if blocked != c.blocked {
				t.Errorf("%s (%s): blocked=%v, want %v", c.name, fam, blocked, c.blocked)
			}
		}
	}
	if len(AppBlockRows) != 2 {
		t.Fatalf("%d rows, want one per address family", len(AppBlockRows))
	}
}

func TestEveryProcessDerivesTheSameKeysForAPath(t *testing.T) {
	a := AppBlockKey(`\Device\HarddiskVolume3\Program Files\X\tool.exe`, 0)
	if b := AppBlockKey(`\device\harddiskvolume3\program files\x\TOOL.EXE`, 0); a != b {
		t.Fatal("the key depends on the path's case; WFP compares the path lower-cased")
	}
	seen := map[GUID]bool{}
	for _, p := range []string{`\Device\HarddiskVolume3\a.exe`, `\Device\HarddiskVolume3\b.exe`} {
		for i := range AppBlockRows {
			k := AppBlockKey(p, i)
			if seen[k] {
				t.Fatalf("two rows share the key %s", k)
			}
			seen[k] = true
		}
	}
}

// liveProbe copies curl (so its path is ours alone) and returns its path and a probe: curl's exit code connecting
// to a TEST-NET address that never answers (7: refused at once; 28: timed out, it left).
func liveProbe(t *testing.T, name string) (string, func() (int, time.Duration)) {
	t.Helper()
	if os.Getenv("DSSE_APPBLOCK_LIVETEST") != "1" {
		t.Skip("set DSSE_APPBLOCK_LIVETEST=1 to add WFP filters on this PC")
	}
	p := filepath.Join(t.TempDir(), name)
	b, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return p, func() (int, time.Duration) {
		start := time.Now()
		err := exec.Command(p, "-sS", "--connect-timeout", "3", "http://192.0.2.1:9/").Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), time.Since(start)
		}
		return 0, time.Since(start)
	}
}

// TestHelperPlaceABlockAndDie is not a test: a child process places a block and ends without closing anything,
// as a crashed agent would.
func TestHelperPlaceABlockAndDie(t *testing.T) {
	nt := os.Getenv("DSSE_APPBLOCK_CHILD_PATH")
	if nt == "" {
		t.Skip("run by the live tests as a child process")
	}
	if err := NewAppBlocker(os.Getenv("DSSE_APPBLOCK_CHILD_OUTLIVE") == "1").Block(nt); err != nil {
		os.Stdout.WriteString("BLOCK FAILED: " + err.Error() + "\n")
		os.Exit(3)
	}
	os.Exit(0) // no Close: the process just ends
}

func placeInChildAndDie(t *testing.T, nt string, outlive bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperPlaceABlockAndDie$")
	o := "0"
	if outlive {
		o = "1"
	}
	cmd.Env = append(os.Environ(), "DSSE_APPBLOCK_CHILD_PATH="+nt, "DSSE_APPBLOCK_CHILD_OUTLIVE="+o)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
}

// Fail-closed: a block outlives the process that placed it, every process can list it (with both address
// families), and the release lifts it. Fail-open: it goes with the process. Opt-in: DSSE_APPBLOCK_LIVETEST=1.
func TestABlockOutlivesTheAgentOnlyWhenFailClosed(t *testing.T) {
	p, probe := liveProbe(t, "dsse-appblock-outlive.exe")
	nt := ntPathOf(t, p)
	t.Cleanup(func() { _, _ = ReleaseAppBlocks() })

	placeInChildAndDie(t, nt, true)
	rows, err := AppBlockRowsInPlace()
	if err != nil {
		t.Fatal(err)
	}
	v4, v6 := 0, 0
	for _, r := range rows {
		if strings.EqualFold(r.Path, nt) {
			switch r.Layer {
			case LayerALEAuthConnectV4:
				v4++
			case LayerALEAuthConnectV6:
				v6++
			}
		}
	}
	if v4 != 1 || v6 != 1 {
		t.Fatalf("after the placing process died: %d IPv4 and %d IPv6 rows for %s, want 1 and 1", v4, v6, nt)
	}
	if code, d := probe(); code != 7 || d > 2*time.Second {
		t.Fatalf("the block left by a dead process: curl exit %d after %v, want 7 at once", code, d)
	}
	// The next agent lifts it by path, though another process placed it.
	if err := NewAppBlocker(true).Unblock(nt); err != nil {
		t.Fatal(err)
	}
	if code, _ := probe(); code != 28 {
		t.Fatalf("after the next agent lifted it: curl exit %d, want 28", code)
	}
	placeInChildAndDie(t, nt, true)
	paths, err := ReleaseAppBlocks()
	if err != nil || len(paths) != 1 || !strings.EqualFold(paths[0], nt) {
		t.Fatalf("the release: %v %v", paths, err)
	}
	if left, err := AppBlocksInPlace(); err != nil || len(left) != 0 {
		t.Fatalf("after the release: %v %v", left, err)
	}
	if code, _ := probe(); code != 28 {
		t.Fatalf("after the release: curl exit %d, want 28", code)
	}

	placeInChildAndDie(t, nt, false)
	if left, err := AppBlocksInPlace(); err != nil || len(left) != 0 {
		t.Fatalf("fail-open: the block outlived its process: %v %v", left, err)
	}
	if code, _ := probe(); code != 28 {
		t.Fatalf("fail-open, after the process died: curl exit %d, want 28", code)
	}
}
