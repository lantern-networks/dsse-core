//go:build windows

package main

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

type changeWorld struct {
	steps    []string
	toolErr  error
	holdErr  error
	placed   bool
	ownerErr error
}

func (w *changeWorld) install(t *testing.T) {
	t.Helper()
	saved := []any{forChangeRecordServices, forChangePlaceTool, forChangeHold, forChangeForget, forChangeUnpin, pinOwnerWrite}
	t.Cleanup(func() {
		forChangeRecordServices = saved[0].(func(bool, string) bool)
		forChangePlaceTool = saved[1].(func() (string, error))
		forChangeHold = saved[2].(func(string, bool) (bool, error))
		forChangeForget = saved[3].(func(string))
		forChangeUnpin = saved[4].(func() (bool, error))
		pinOwnerWrite = saved[5].(func(string) error)
	})
	forChangeRecordServices = func(bool, string) bool { w.steps = append(w.steps, "record"); return true }
	forChangePlaceTool = func() (string, error) { w.steps = append(w.steps, "tool"); return `C:\t`, w.toolErr }
	forChangeHold = func(string, bool) (bool, error) {
		w.steps = append(w.steps, "hold")
		return w.placed && w.holdErr == nil, w.holdErr
	}
	forChangeForget = func(o string) { w.steps = append(w.steps, "forget:"+o) }
	forChangeUnpin = func() (bool, error) { w.steps = append(w.steps, "unpin"); return true, nil }
	pinOwnerWrite = func(o string) error { w.steps = append(w.steps, "owner:"+o); return w.ownerErr }
}

// ★ FOURTEENTH REVIEW, R14-9: the owner of the pin is recorded only after the pinned hold is in place; a change that
// stops before that forgets only the records it wrote; a pin whose owner cannot be recorded is not left pinned.
func TestTheOwnerIsRecordedOnlyOnceThePinIsInPlace(t *testing.T) {
	cases := []struct {
		name    string
		w       changeWorld
		wantErr bool
		want    string
	}{
		{"placed", changeWorld{placed: true}, false, "record,tool,hold,owner:T"},
		{"fail-open: nothing placed, no owner", changeWorld{placed: false}, false, "record,tool,hold"},
		{"no release tool", changeWorld{placed: true, toolErr: errors.New("access denied")}, true, "record,tool,forget:T"},
		{"the hold could not be placed", changeWorld{placed: true, holdErr: errors.New("wfp")}, true, "record,tool,hold,forget:T"},
		{"the owner could not be written", changeWorld{placed: true, ownerErr: errors.New("disk")}, true, "record,tool,hold,owner:T,unpin"},
	}
	for _, c := range cases {
		w := c.w
		w.install(t)
		err := doHoldFailClosedFor(`C:\x`, "T")
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v", c.name, err)
		}
		if got := strings.Join(w.steps, ","); got != c.want {
			t.Errorf("%s: steps %s, want %s", c.name, got, c.want)
		}
	}
}

// ★ FOURTEENTH REVIEW, R14-10: the restart record lives in the folder only SYSTEM and Administrators can write, and is
// read only once that is shown — never in %ProgramData%\DSSE beside the enrolment.
func TestTheRestartRecordIsKeptWhereOnlyAnAdministratorCanWrite(t *testing.T) {
	b := string(src(t, "update_keys_in_force_windows.go"))
	for _, fn := range []string{"ReadMarker", "WriteMarker", "ClearMarker"} {
		body := regexp.MustCompile(`(?s)\nfunc \(o \*windowsUpdaterOps\) ` + fn + `\(.*?\n\}\n`).FindString(b)
		if body == "" {
			t.Fatalf("%s not found", fn)
		}
		if strings.Contains(body, "enrolmentDir") || strings.Contains(body, "o.marker()") {
			t.Errorf("%s still uses the data folder", fn)
		}
	}
	read := regexp.MustCompile(`(?s)\nfunc \(o \*windowsUpdaterOps\) ReadMarker\(.*?\n\}\n`).FindString(b)
	if !strings.Contains(read, "readHoldFile(updaterRestartRecord)") {
		t.Error("the record is not read through the verified reader")
	}
	write := regexp.MustCompile(`(?s)\nfunc \(o \*windowsUpdaterOps\) WriteMarker\(.*?\n\}\n`).FindString(b)
	if !strings.Contains(write, "writeHoldFile(updaterRestartRecord") {
		t.Error("the record is not written through the verified writer")
	}
}
