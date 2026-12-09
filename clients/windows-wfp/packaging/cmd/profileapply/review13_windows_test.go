//go:build windows

package main

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

// afterWorld stands in for everything the after-failure step reads and does, so these tests never touch this
// machine's WFP, services, files or event log.
type afterWorld struct {
	pinned     bool
	pinErr     error
	lockErr    error
	owner      string
	ownerKnown bool
	steerOff   bool
	restored   int
	keepers    []string
	written    []string
	decisions  []string
}

func (w *afterWorld) install(t *testing.T) {
	saved := []any{afterHoldPresent, afterHoldPinned, afterHoldLock, afterPinOwnerState, afterSteerDisabled, afterRestoreServices, afterStartKeeper, pinOwnerWrite, recordHoldDecision}
	t.Cleanup(func() {
		afterHoldPresent = saved[0].(func() (int, bool, error))
		afterHoldPinned = saved[1].(func() (bool, error))
		afterHoldLock = saved[2].(func(time.Duration) (func(), error))
		afterPinOwnerState = saved[3].(func() (string, bool))
		afterSteerDisabled = saved[4].(func() bool)
		afterRestoreServices = saved[5].(func() (bool, error))
		afterStartKeeper = saved[6].(func(int, string) error)
		pinOwnerWrite = saved[7].(func(string) error)
		recordHoldDecision = saved[8].(func(bool, string, string, string))
	})
	afterHoldPresent = func() (int, bool, error) { return 8, true, nil }
	afterHoldPinned = func() (bool, error) { return w.pinned, w.pinErr }
	afterHoldLock = func(time.Duration) (func(), error) {
		if w.lockErr != nil {
			return nil, w.lockErr
		}
		return func() {}, nil
	}
	afterPinOwnerState = func() (string, bool) { return w.owner, w.ownerKnown }
	afterSteerDisabled = func() bool { return w.steerOff }
	afterRestoreServices = func() (bool, error) { w.restored++; return true, nil }
	afterStartKeeper = func(_ int, owner string) error { w.keepers = append(w.keepers, owner); return nil }
	pinOwnerWrite = func(owner string) error { w.written = append(w.written, owner); return nil }
	recordHoldDecision = func(_ bool, step, decision, _ string) { w.decisions = append(w.decisions, step+"/"+decision) }
}

// ★ THIRTEENTH REVIEW, U1: a failed or cancelled installer leaves a pin it does not own alone \u2014 no lift, no unpin,
// no keeper, no services touched \u2014 through the production entry point.
func TestAFailedInstallerLeavesAPinItDoesNotOwnAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		w    afterWorld
	}{
		{"another change's pin", afterWorld{pinned: true, owner: "U", ownerKnown: true}},
		{"a pin whose owner cannot be read", afterWorld{pinned: true, ownerKnown: false}},
		{"a pin that cannot be read", afterWorld{pinErr: errors.New("rpc")}},
		{"the hold lock is not free", afterWorld{pinned: true, ownerKnown: true, lockErr: errors.New("timeout")}},
	} {
		w := c.w
		w.install(t)
		if err := doAfterFailedChange(`C:\x`, ""); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(w.keepers) != 0 || w.restored != 0 || len(w.written) != 0 {
			t.Errorf("%s: keepers=%v restored=%d written=%v \u2014 the step acted on a hold that is not its own", c.name, w.keepers, w.restored, w.written)
		}
		if strings.Join(w.decisions, ",") != "after-failed-change/kept" {
			t.Errorf("%s: decisions %v", c.name, w.decisions)
		}
	}
}

// U1: the installer's own pin (no owner) is claimed with a fresh owner and handed to a keeper with that owner; a
// hold without a pin goes to a keeper with none; a failed removal with the agent stopped starts nothing.
func TestAFailedInstallerHandsItsOwnHoldToAKeeper(t *testing.T) {
	w := afterWorld{pinned: true, ownerKnown: true}
	w.install(t)
	_ = doAfterFailedChange(`C:\x`, "")
	if len(w.written) != 1 || len(w.written[0]) != 32 || len(w.keepers) != 1 || w.keepers[0] != w.written[0] || w.restored != 1 {
		t.Fatalf("own pin: written=%v keepers=%v restored=%d", w.written, w.keepers, w.restored)
	}
	w = afterWorld{ownerKnown: true}
	w.install(t)
	_ = doAfterFailedChange(`C:\x`, "")
	if len(w.written) != 0 || len(w.keepers) != 1 || w.keepers[0] != "" {
		t.Fatalf("unpinned hold: written=%v keepers=%v", w.written, w.keepers)
	}
	w = afterWorld{pinned: true, ownerKnown: true, steerOff: true}
	w.install(t)
	_ = doAfterFailedChange(`C:\x`, "ALL")
	if len(w.keepers) != 0 || w.restored != 0 {
		t.Fatalf("failed removal, agent stopped: keepers=%v restored=%d", w.keepers, w.restored)
	}
	w = afterWorld{pinned: true, ownerKnown: true}
	w.install(t)
	_ = doAfterFailedChange(`C:\x`, "ALL")
	if len(w.keepers) != 1 || w.restored != 0 {
		t.Fatalf("failed removal, agent running: keepers=%v restored=%d", w.keepers, w.restored)
	}
}

// ★ THIRTEENTH REVIEW, U2: an updater change with services to put back gets the release tool (the keeper's
// source) even where no hold is placed (fail-open); no tool, no change.
func TestAChangeWithServicesToPutBackGetsAKeeperOnAFailOpenEndpoint(t *testing.T) {
	saved := []any{forChangeRecordServices, forChangePlaceTool, forChangeHold, pinOwnerWrite}
	defer func() {
		forChangeRecordServices = saved[0].(func(bool, string) bool)
		forChangePlaceTool = saved[1].(func() (string, error))
		forChangeHold = saved[2].(func(string, bool) (bool, error))
		pinOwnerWrite = saved[3].(func(string) error)
	}()
	var placed, held int
	var toolErr error
	recorded := true
	forChangeRecordServices = func(bool, string) bool { return recorded }
	forChangePlaceTool = func() (string, error) { placed++; return `C:\t`, toolErr }
	forChangeHold = func(string, bool) (bool, error) { held++; return false, nil } // the fail-open decision is inside; it places nothing
	pinOwnerWrite = func(string) error { return nil }
	if err := doHoldFailClosedFor(`C:\x`, "T"); err != nil || placed != 1 || held != 1 {
		t.Fatalf("recorded: err=%v placed=%d held=%d", err, placed, held)
	}
	placed, held, toolErr = 0, 0, errors.New("refused")
	if err := doHoldFailClosedFor(`C:\x`, "T"); err == nil || held != 0 {
		t.Fatalf("no tool: err=%v held=%d \u2014 the change must stop", err, held)
	}
	placed, held, toolErr, recorded = 0, 0, nil, false
	if err := doHoldFailClosedFor(`C:\x`, "T"); err != nil || placed != 0 || held != 1 {
		t.Fatalf("nothing recorded: err=%v placed=%d held=%d", err, placed, held)
	}
}

// U2: the keeper finishes the record on the "no hold" path too, and removes it only once the SCM confirms the
// helpers disabled and (if they were stopped) stopped.
func TestTheRecordIsFinishedOnlyOnceTheSCMConfirmsIt(t *testing.T) {
	h := src(t, "hold_recovery_windows.go")
	keeper := regexp.MustCompile(`(?s)\nfunc doKeepHoldUntilSteering\(.*?\n\}\n`).Find(h)
	if !regexp.MustCompile(`"keeper", "none", [^
]*
(\s*//[^
]*
)*\s*finishRecord\(owner\)\s*return nil`).Match(keeper) {
		t.Error("the keeper does not finish the record when there is no hold (fail-open)")
	}
	fin := regexp.MustCompile(`(?s)\nfunc finishRecord\(.*?\n\}\n`).Find(h)
	if !regexp.MustCompile(`(?s)verified, err := finishEnforce\(owner\)\s*if !verified \{.*?\} else if .*?removeHoldFile\(servicesBeforeName\)`).Match(fin) {
		t.Error("the record is removed without the SCM confirming it")
	}
	enf := regexp.MustCompile(`(?s)\nfunc enforceRecordedHelpers\(.*?\n\}\n`).Find(h)
	if !regexp.MustCompile(`(?s)if !helperConfirmed\(s, rec\.Running\[name\]\) \{\s*verified = false`).Match(enf) {
		t.Error("the helpers are not confirmed by asking the SCM again")
	}
	conf := regexp.MustCompile(`(?s)\nfunc helperConfirmed\(.*?\n\}\n`).Find(h)
	if !regexp.MustCompile(`cfg\.StartType == windows\.SERVICE_DISABLED && \(wasRunning \|\| st\.State == svc\.Stopped\)`).Match(conf) {
		t.Error("confirmation does not require disabled and stopped")
	}
}
