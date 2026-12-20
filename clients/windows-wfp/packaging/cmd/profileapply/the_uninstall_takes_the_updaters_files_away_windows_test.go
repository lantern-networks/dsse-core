//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// ★ 0.5.2 A10: after a removal that succeeded, the updater's files and the release tool folder are removed; what
// names the deployment and the administrator's local plan stay; an update in progress, or a hold still in place,
// keeps what it needs.

type a10Rig struct {
	t    *testing.T
	root string // %ProgramData%\DSSE
	hold bool
	err  error
}

func newA10Rig(t *testing.T) *a10Rig {
	t.Helper()
	r := &a10Rig{t: t, root: filepath.Join(t.TempDir(), "DSSE")}
	savedDir, savedVerify, savedHold := escrowDirOverride, verifyHoldPlace, holdStillInPlace
	escrowDirOverride = r.root
	verifyHoldPlace = func(string, string) error { return nil }
	holdStillInPlace = func() (bool, error) { return r.hold, r.err }
	t.Cleanup(func() { escrowDirOverride, verifyHoldPlace, holdStillInPlace = savedDir, savedVerify, savedHold })
	return r
}

func (r *a10Rig) put(rel string, data string) {
	r.t.Helper()
	p := filepath.Join(r.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// installed lays out what a machine holds after an install, an update and a hold drill.
func (r *a10Rig) installed() {
	for _, f := range []string{
		`fail-closed-hold\profileapply.exe`, `fail-closed-hold\keeper-123.exe`, `fail-closed-hold\decisions.log`,
		`fail-closed-hold\hold.lock`,
		`update\update.lock`, `update\journal.json`, `update\reports\2026-12-19T023525Z-aue_1.json`,
		`update\reports\last-refusal`, `update\plan.json`,
		`enroll\device.json`, `install-profile.json`, `profile_signing_key.txt`, `trust_anchor_pointer.json`,
	} {
		r.put(f, "x")
	}
}

func (r *a10Rig) left() []string {
	r.t.Helper()
	var out []string
	_ = filepath.Walk(r.root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			rel, _ := filepath.Rel(r.root, p)
			out = append(out, rel)
		}
		return nil
	})
	sort.Strings(out)
	return out
}

var keptAfterUninstall = []string{
	`enroll\device.json`, `install-profile.json`, `profile_signing_key.txt`, `trust_anchor_pointer.json`, `update\plan.json`,
}

func TestTheUninstallTakesTheUpdatersFilesAway(t *testing.T) {
	r := newA10Rig(t)
	r.installed()
	if err := doForgetUninstallRecord(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.left(), " "); got != strings.Join(keptAfterUninstall, " ") {
		t.Fatalf("left after the uninstall:\n%s\nwant:\n%s", got, strings.Join(keptAfterUninstall, " "))
	}
	if _, err := os.Stat(filepath.Join(r.root, "fail-closed-hold")); !os.IsNotExist(err) {
		t.Fatal("the release tool folder is still there")
	}
}

func TestWithNothingButTheUpdatersFilesTheDataFolderGoes(t *testing.T) {
	r := newA10Rig(t)
	r.put(`fail-closed-hold\decisions.log`, "x")
	r.put(`update\update.lock`, "")
	if err := doForgetUninstallRecord(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.root); !os.IsNotExist(err) {
		t.Fatalf("an empty data folder is left: %v", r.left())
	}
}

func TestAnUpdateInProgressKeepsEverything(t *testing.T) {
	for _, c := range []struct {
		name string
		mark func(r *a10Rig)
	}{
		{"its services record", func(r *a10Rig) {
			b, _ := json.Marshal(servicesRecord{Owner: "a1b2c3", Taken: time.Now().UTC(), Types: map[string]uint32{}, Running: map[string]bool{}})
			r.put(`fail-closed-hold\`+servicesBeforeName, string(b))
		}},
		{"its pin owner", func(r *a10Rig) { r.put(`fail-closed-hold\`+pinOwnerName, "a1b2c3") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newA10Rig(t)
			r.installed()
			c.mark(r)
			before := r.left()
			if err := doForgetUninstallRecord(); err != nil {
				t.Fatal(err)
			}
			if got := r.left(); strings.Join(got, " ") != strings.Join(before, " ") {
				t.Fatalf("an update in progress lost files:\nbefore %v\nafter  %v", before, got)
			}
		})
	}
}

func TestAHoldStillInPlaceKeepsItsReleaseTool(t *testing.T) {
	for _, c := range []struct {
		name string
		hold bool
		err  error
	}{{"in place", true, nil}, {"cannot be read", false, errors.New("FwpmEngineOpen0: 0x5")}} {
		t.Run(c.name, func(t *testing.T) {
			r := newA10Rig(t)
			r.installed()
			r.hold, r.err = c.hold, c.err
			_ = doForgetUninstallRecord()
			if _, err := os.Stat(filepath.Join(r.root, `fail-closed-hold\profileapply.exe`)); err != nil {
				t.Fatal("the tool that lifts the hold was removed while the hold may be in place")
			}
			if _, err := os.Stat(filepath.Join(r.root, `update\update.lock`)); !os.IsNotExist(err) {
				t.Fatal("the updater's files stayed with the hold")
			}
		})
	}
}

// A junction in the update folder is removed itself; what it points at is not touched.
func TestALinkInTheUpdateFolderIsNotFollowed(t *testing.T) {
	r := newA10Rig(t)
	r.installed()
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(r.root, `update\staging`)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	if err := doForgetUninstallRecord(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatal("the junction is still there")
	}
	if _, err := os.Stat(filepath.Join(outside, "keep.txt")); err != nil {
		t.Fatal("the uninstall followed a junction and removed what it points at")
	}
}

// A file that cannot be removed (a keeper still running) is reported, and the rest still goes.
func TestAFileThatCannotBeRemovedIsReported(t *testing.T) {
	r := newA10Rig(t)
	r.installed()
	// A running keeper's image cannot be deleted; a handle opened without FILE_SHARE_DELETE stands in for it.
	busy := filepath.Join(r.root, `fail-closed-hold\keeper-123.exe`)
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(busy), windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	if err := doForgetUninstallRecord(); err == nil {
		t.Fatal("a file that could not be removed was not reported")
	}
	if _, err := os.Stat(filepath.Join(r.root, `update\update.lock`)); !os.IsNotExist(err) {
		t.Fatal("one file that could not be removed stopped the rest")
	}
}
