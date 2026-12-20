//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The place check against the real file system (R4-1). Elevated: it makes folders under C:\Program Files and C:\.

func ntOf(t *testing.T, p string) string {
	t.Helper()
	vol := filepath.VolumeName(p)
	buf := make([]uint16, 512)
	n, err := windows.QueryDosDevice(windows.StringToUTF16Ptr(vol), &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Fatalf("QueryDosDevice(%s): %v", vol, err)
	}
	return windows.UTF16ToString(buf[:n]) + p[len(vol):]
}

func needElevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated test run (it makes folders under C:\\Program Files)")
	}
}

// scratchDir makes a new folder under parent, removed when the test ends.
func scratchDir(t *testing.T, parent string) string {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	d := filepath.Join(parent, "dsse-place-test-"+hex.EncodeToString(b))
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func putTool(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "tool.exe")
	b, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// adminOwned leaves the folder and everything in it as an installer running as SYSTEM would: owned by
// BUILTIN\Administrators, with the permissions it inherits (Program Files' inherit-only CREATOR OWNER entry then
// becomes an entry for that owner). An elevated Windows program (Explorer, PowerShell) makes folders that are owned by
// Administrators already. A process started from an MSYS shell (Git Bash) is not one: the shell sets its token's
// default owner to the person's account, so what it makes is owned by that account, which also gets full control
// through the same CREATOR OWNER entry. These tests set the owner explicitly so that they do not depend on the shell.
func adminOwned(t *testing.T, dir string) string {
	t.Helper()
	icacls(t, dir, "/setowner", "*S-1-5-32-544", "/T", "/C")
	icacls(t, dir, "/reset", "/T", "/C")
	return dir
}

// pfTool puts tool.exe in a new administrator-owned folder under Program Files (sub: folders in between).
func pfTool(t *testing.T, sub ...string) (dir, tool string) {
	t.Helper()
	dir = scratchDir(t, os.Getenv("ProgramFiles"))
	tool = putTool(t, filepath.Join(append([]string{dir}, sub...)...))
	adminOwned(t, dir)
	return dir, tool
}

func icacls(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v\n%s", args, err, out)
	}
}

func me(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func wantPlace(t *testing.T, p string, ok bool, where string) {
	t.Helper()
	got := realExclusionLocation(ntOf(t, p))
	if got.ok != ok || (!ok && got.where != where) {
		t.Fatalf("%s: %+v, want ok=%v where=%q", p, got, ok, where)
	}
	t.Logf("%s: %s", p, got)
}

func TestTheRealPlaceCheck(t *testing.T) {
	needElevated(t)
	pf := os.Getenv("ProgramFiles")
	drive := filepath.VolumeName(pf) + `\`

	t.Run("a new folder under Program Files, owned by Administrators", func(t *testing.T) {
		_, p := pfTool(t)
		wantPlace(t, p, true, "")
	})
	t.Run("a new folder under Program Files owned by the person's own account", func(t *testing.T) {
		d := scratchDir(t, pf)
		p := putTool(t, d)
		icacls(t, d, "/setowner", me(t), "/T", "/C")
		wantPlace(t, p, false, "its folder")
	})
	t.Run("only CREATOR OWNER, inherit-only, beyond the defaults", func(t *testing.T) {
		d, p := pfTool(t)
		icacls(t, d, "/grant", "*S-1-3-0:(OI)(CI)(IO)F")
		wantPlace(t, p, true, "")
	})
	t.Run("a new folder under the drive root, with its default permissions", func(t *testing.T) {
		d := scratchDir(t, drive)
		p := putTool(t, d)
		adminOwned(t, d)
		wantPlace(t, p, false, "its folder")
	})
	t.Run("the user's own folder", func(t *testing.T) {
		wantPlace(t, putTool(t, scratchDir(t, os.Getenv("LOCALAPPDATA"))), false, "a folder above it")
	})
	t.Run("Users may write the file", func(t *testing.T) {
		_, p := pfTool(t)
		icacls(t, p, "/grant", "*S-1-5-32-545:(W)")
		wantPlace(t, p, false, "the file")
	})
	t.Run("this person's account (an administrator) may write the file", func(t *testing.T) {
		_, p := pfTool(t)
		icacls(t, p, "/grant", me(t)+":(W)")
		wantPlace(t, p, false, "the file")
	})
	t.Run("the file belongs to this person's account", func(t *testing.T) {
		_, p := pfTool(t)
		icacls(t, p, "/setowner", me(t))
		wantPlace(t, p, false, "the file")
	})
	t.Run("Users may create files in its folder", func(t *testing.T) {
		d, p := pfTool(t)
		icacls(t, d, "/grant", "*S-1-5-32-545:(WD)")
		wantPlace(t, p, false, "its folder")
	})
	t.Run("Users may delete a folder above it", func(t *testing.T) {
		d, p := pfTool(t, "inner")
		icacls(t, d, "/grant", "*S-1-5-32-545:(DE)")
		wantPlace(t, p, false, "a folder above it")
	})
	t.Run("Users may only create folders in a folder above it", func(t *testing.T) {
		d, p := pfTool(t, "inner")
		icacls(t, d, "/grant", "*S-1-5-32-545:(AD)")
		wantPlace(t, p, true, "")
	})
	t.Run("a junction in the path", func(t *testing.T) {
		d, _ := pfTool(t, "real")
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(d, "link"), filepath.Join(d, "real")).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v %s", err, out)
		}
		wantPlace(t, filepath.Join(d, "link", "tool.exe"), false, "cannot be confirmed")
	})
	t.Run("nothing at the path: its folder decides", func(t *testing.T) {
		d := adminOwned(t, scratchDir(t, pf))
		wantPlace(t, filepath.Join(d, "gone.exe"), true, "")
		d = adminOwned(t, scratchDir(t, drive))
		wantPlace(t, filepath.Join(d, "gone.exe"), false, "its folder")
	})
	t.Run("not a local disk", func(t *testing.T) {
		got := realExclusionLocation(`\Device\Mup\server\share\tool.exe`)
		if got.ok || got.where != "cannot be confirmed" || !strings.Contains(got.detail, "not on a local disk") {
			t.Fatalf("a network path: %+v", got)
		}
	})
}
