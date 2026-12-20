//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// R4-1 (12-19). The driver bypasses a signature-verified app by its path alone, so a signature exclusion may stand
// only where nobody but the administrators can put another file (or a DLL beside it): elsewhere the app is steered
// like any other. Whatever takes a path out of the table, its block is in place before the table without it is
// written; on a fail-closed endpoint the blocks outlive the agent, and the next agent lifts them on the first write
// the driver takes.

var r41Signer = sigResult{valid: true, org: "contoso", thumbprint: "ab12cd", publisher: "contoso software ltd"}

// r41Forms are the four signature forms, each matching r41Signer's tool.exe.
var r41Forms = []string{"subject:contoso", "thumbprint:ab12cd", "publisher:contoso software", "signed:tool.exe"}

func placeSigned(f *fakeFiles, b *appBypass, st fileStamp, sig sigResult) {
	f.set(toolWin32, st)
	f.set(toolAtNT, st)
	f.prime(b, toolWin32, sig)
	f.prime(b, toolAtNT, sig)
}

// r41Decide runs one of the three ways an image is decided, with rules, through the rig's real publisher.
type r41Path struct {
	name   string
	decide func(r *r31Rig, rules []string) bool
}

func r41Paths() []r41Path {
	now := time.Unix(1_800_000_000, 0)
	return []r41Path{
		{"periodic scan", func(r *r31Rig, rules []string) bool {
			prev := runningImages
			runningImages = func() []runningImage { return []runningImage{{win32: toolWin32, nt: toolNT}} }
			defer func() { runningImages = prev }()
			_ = scanRunningIntoStore(r.b, rules, r.s, now, r.pub.publish)
			_ = r.pub.publish()
			_, in := r.s.get(toolNT)
			return in
		}},
		{"learn-on-steer", func(r *r31Rig, rules []string) bool {
			ok, _ := learnFromSteeredFlow(r.b, rules, r.s, steeredApp{win32: toolWin32, nt: toolNT}, now, r.pub.publish)
			if ok {
				_ = r.pub.publish()
			}
			return ok
		}},
		{"process creation", func(r *r31Rig, rules []string) bool {
			return decideLaunch(r.b, rules, r.s, r.pub, 1, toolWin32, toolNT)
		}},
	}
}

func TestOnlyAPlaceAdministratorsAloneCanChangeIsExcluded(t *testing.T) {
	places := []string{"the file", "its folder", "a folder above it", "cannot be confirmed"}
	for _, p := range r41Paths() {
		for _, rule := range r41Forms {
			t.Run(p.name+"/"+rule+"/administrators only", func(t *testing.T) {
				r := newR31Rig(t)
				usePlaces(t)
				placeSigned(r.f, r.b, stampN(1), r41Signer)
				if !p.decide(r, []string{rule}) || !r.drv.holds(toolNT) {
					t.Fatalf("a signed file in a place only administrators can change was not excluded (driver %v)", r.drv.held)
				}
			})
			for _, where := range places {
				t.Run(p.name+"/"+rule+"/"+where, func(t *testing.T) {
					r := newR31Rig(t)
					pl := usePlaces(t)
					pl.changeable(toolNT, where)
					placeSigned(r.f, r.b, stampN(1), r41Signer)
					var admitted bool
					out := captureStdouterr(t, func() { admitted = p.decide(r, []string{rule}) })
					if admitted || r.drv.holds(toolNT) || len(r.s.list()) != 0 {
						t.Fatalf("a signed file whose place %q can be changed was excluded", where)
					}
					if got := connection(r.drv, r.bl, toolNT); got != "edge" {
						t.Fatalf("its connection: %s, want edge (steered, not stopped)", got)
					}
					if !strings.Contains(out, "is NOT excluded: "+where) || !strings.Contains(out, fmt.Sprintf("%q", rule)) {
						t.Fatalf("the refusal was not reported with its reason and rule:\n%s", out)
					}
					// Said once per file and rule; judged again on every launch (no stamp is kept).
					out = captureStdouterr(t, func() { admitted = p.decide(r, []string{rule}) })
					if admitted || strings.Contains(out, "is NOT excluded") {
						t.Fatalf("second time: admitted %v, output:\n%s", admitted, out)
					}
					pl.fine(toolNT)
					if !p.decide(r, []string{rule}) {
						t.Fatal("once the place is fine, the next decision must judge it again and admit it")
					}
				})
			}
		}
	}
}

// A file whose version cannot be read is not admitted: nothing could later tell it from a replacement.
func TestAFileThatCannotBeIdentifiedIsNotExcluded(t *testing.T) {
	for _, p := range r41Paths() {
		t.Run(p.name, func(t *testing.T) {
			r := newR31Rig(t)
			usePlaces(t)
			placeSigned(r.f, r.b, stampN(1), r41Signer)
			r.f.cannotRead(toolAtNT)
			if p.decide(r, r31Rules) || r.drv.holds(toolNT) {
				t.Fatal("a file whose version cannot be read was excluded")
			}
		})
	}
}

// The same on a real signed file (copied curl), whose signature verifies on its own when its version cannot be
// read: only the stamp keeps it out.
func TestASignedFileThatCannotBeIdentifiedIsNotExcluded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dsse-stampless.exe")
	b, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	nt := ntOf(t, p)
	f := useFakeFiles(t)
	f.set(p, stampN(1))
	f.cannotRead(creationPath(nt))
	rules := []string{"signed:dsse-stampless.exe"}
	if !verifyAgainstRules(newMatcher(), rules, p, nt) {
		t.Skip("the copied curl does not verify on this machine")
	}
	s := newVerifiedAppStore()
	usePlaces(t) // also resets the once-per-file-and-rule record
	var ok bool
	out := captureStdouterr(t, func() { ok, _ = reconsiderImage(newMatcher(), rules, s, p, nt, time.Now(), nil) })
	if ok || len(s.list()) != 0 {
		t.Fatal("a signed file whose version cannot be read was excluded")
	}
	if !strings.Contains(out, "is NOT excluded: cannot be confirmed: the version of the file") {
		t.Fatalf("the refusal was not said with its reason:\n%s", out)
	}
}

// sweepRig is the resolver's sweep over the rig: the first sweep has already run (no rule change, no
// re-verification due), and nothing is running unless running is set.
type sweepRig struct {
	*r31Rig
	sw      *exactAppSweeper
	rules   []string
	running []runningImage
	// blockedAtWrite records, for each write, whether toolNT was blocked when the write was made.
	blockedAtWrite []bool
}

func newSweepRig(t *testing.T) *sweepRig {
	r := newR31Rig(t)
	s := &sweepRig{r31Rig: r, rules: append([]string(nil), r31Rules...)}
	write := r.drv.write
	r.pub.write = func() (bool, error) {
		s.blockedAtWrite = append(s.blockedAtWrite, r.bl.blocked[strings.ToLower(toolNT)])
		return write()
	}
	now := time.Unix(1_800_000_000, 0)
	s.sw = &exactAppSweeper{rb: r.b, procRB: newMatcher(), store: r.s, publish: r.pub.publish,
		rules: func() []string { return s.rules }, reverifyEvery: 5 * time.Minute, lastRules: s.rules, lastReverify: now}
	prev := runningImages
	runningImages = func() []runningImage { return s.running }
	t.Cleanup(func() { runningImages = prev })
	return s
}

// sweepAt runs one sweep at a time after the rig's start.
func (s *sweepRig) sweepAt(after time.Duration) {
	s.sw.sweep(time.Unix(1_800_000_000, 0).Add(after))
}

// admitAndEnd launches tool.exe (admitted, written) and lets it end.
func (s *sweepRig) admitAndEnd(t *testing.T) {
	t.Helper()
	placeSigned(s.f, s.b, stampN(1), r41Signer)
	if !decideLaunch(s.b, s.rules, s.s, s.pub, 1, toolWin32, toolNT) || !s.drv.holds(toolNT) {
		t.Fatal("rig: tool.exe was not admitted")
	}
	s.blockedAtWrite = nil
}

// withdrawnBlockedFirst checks the path left the driver's table on this sweep, and was blocked before that write.
func (s *sweepRig) withdrawnBlockedFirst(t *testing.T, what string) {
	t.Helper()
	if s.drv.holds(toolNT) || len(s.s.list()) != 0 {
		t.Fatalf("%s: the path is still in the table (driver %v)", what, s.drv.held)
	}
	if len(s.blockedAtWrite) == 0 || !s.blockedAtWrite[len(s.blockedAtWrite)-1] {
		t.Fatalf("%s: the path was not blocked when the table without it was written (%v)", what, s.blockedAtWrite)
	}
	if got := connection(s.drv, s.bl, toolNT); got != "edge" {
		t.Fatalf("%s: after the write went through its connection is %s, want edge", what, got)
	}
}

// R4-1 addendum 1: the sweep checks every path in the table, running or not.
func TestAFileReplacedAfterItsAppEndedIsWithdrawnOnTheNextSweep(t *testing.T) {
	t.Run("replaced", func(t *testing.T) {
		s := newSweepRig(t)
		s.admitAndEnd(t)
		placeSigned(s.f, s.b, stampN(2), sigResult{}) // an unsigned file, while nothing runs from the path
		s.sweepAt(30 * time.Second)                   // no rule change, re-verification not due
		s.withdrawnBlockedFirst(t, "a replaced file")
	})
	t.Run("cannot be identified", func(t *testing.T) {
		s := newSweepRig(t)
		s.admitAndEnd(t)
		s.f.cannotRead(toolAtNT)
		s.sweepAt(30 * time.Second)
		s.withdrawnBlockedFirst(t, "a file whose version cannot be read")
	})
	t.Run("cannot be identified, though it reads as the stamp it was admitted with", func(t *testing.T) {
		s := newSweepRig(t)
		placeSigned(s.f, s.b, fileStamp{}, r41Signer) // the zero stamp: what an unreadable file reads as here
		if !decideLaunch(s.b, s.rules, s.s, s.pub, 1, toolWin32, toolNT) {
			t.Fatal("rig: not admitted")
		}
		s.blockedAtWrite = nil
		s.f.cannotRead(toolAtNT)
		s.sweepAt(30 * time.Second)
		s.withdrawnBlockedFirst(t, "a file whose version can no longer be read")
	})
	t.Run("the same file in the same place is not judged again", func(t *testing.T) {
		s := newSweepRig(t)
		s.admitAndEnd(t)
		// Were it judged again it would now fail.
		s.f.prime(s.b, toolWin32, sigResult{})
		s.f.prime(s.b, toolAtNT, sigResult{})
		writes := s.drv.writes
		s.sweepAt(30 * time.Second)
		if !s.drv.holds(toolNT) || s.drv.writes != writes || s.bl.placed != 0 {
			t.Fatalf("an unchanged entry was disturbed: driver %v, writes %d->%d, blocks placed %d", s.drv.held, writes, s.drv.writes, s.bl.placed)
		}
	})
}

func TestAPlaceThatBecomesChangeableIsWithdrawnOnTheNextSweep(t *testing.T) {
	s := newSweepRig(t)
	pl := usePlaces(t)
	s.admitAndEnd(t)
	pl.changeable(toolNT, "a folder above it")
	s.sweepAt(30 * time.Second) // the same file (stamp unchanged)
	s.withdrawnBlockedFirst(t, "a place that became changeable")
	// Still running from there: the scan judges it again, and does not admit it.
	s.running = []runningImage{{win32: toolWin32, nt: toolNT}}
	s.sweepAt(60 * time.Second)
	if s.drv.holds(toolNT) {
		t.Fatal("the scan admitted a file in a changeable place")
	}
}

// Whatever the reason a path leaves the table, it is blocked before the table without it is written.
func TestEveryWithdrawalIsBlockedBeforeTheWrite(t *testing.T) {
	t.Run("the rule is removed", func(t *testing.T) {
		s := newSweepRig(t)
		s.admitAndEnd(t)
		s.rules = nil
		s.sweepAt(30 * time.Second)
		s.withdrawnBlockedFirst(t, "a removed rule")
	})
	t.Run("the periodic re-verification fails", func(t *testing.T) {
		s := newSweepRig(t)
		s.admitAndEnd(t)
		// The re-verification drops the cache and checks the file for real: C:\Apps\tool.exe does not exist.
		s.sweepAt(6 * time.Minute)
		s.withdrawnBlockedFirst(t, "a failed re-verification")
	})
	t.Run("the table's cap", func(t *testing.T) {
		s := newSweepRig(t)
		s.admitAndEnd(t)
		base := time.Unix(1_800_000_000, 0)
		for i := 0; i < wfpMaxExactApps; i++ { // newer entries push tool.exe (the least recently seen) out
			nt := fmt.Sprintf(`\Device\HarddiskVolume3\Apps\other%02d.exe`, i)
			s.s.add(verifiedApp{win32: fmt.Sprintf(`C:\Apps\other%02d.exe`, i), nt: nt, lastSeen: base.Add(time.Duration(i+1) * time.Minute), stampOK: true})
		}
		s.blockedAtWrite = nil
		if err := s.pub.publish(); err != nil {
			t.Fatal(err)
		}
		if s.drv.holds(toolNT) || len(s.blockedAtWrite) != 1 || !s.blockedAtWrite[0] {
			t.Fatalf("the capped-out path: driver holds it %v, blocked at the write %v", s.drv.holds(toolNT), s.blockedAtWrite)
		}
	})
	t.Run("the file changed (process creation)", func(t *testing.T) {
		s := newSweepRig(t)
		s.admitAndEnd(t)
		placeSigned(s.f, s.b, stampN(2), sigResult{})
		decideLaunch(s.b, s.rules, s.s, s.pub, 2, toolWin32, toolNT)
		s.withdrawnBlockedFirst(t, "a replaced file at its launch")
	})
	t.Run("a signed replacement: a short block, then back in the table", func(t *testing.T) {
		s := newSweepRig(t)
		s.admitAndEnd(t)
		placeSigned(s.f, s.b, stampN(3), r41Signer)
		if !decideLaunch(s.b, s.rules, s.s, s.pub, 2, toolWin32, toolNT) {
			t.Fatal("the signed replacement was not admitted again")
		}
		if len(s.blockedAtWrite) < 2 || !s.blockedAtWrite[0] {
			t.Fatalf("the withdrawal's write was not preceded by the block: %v", s.blockedAtWrite)
		}
		if !s.drv.holds(toolNT) || len(s.bl.blocked) != 0 {
			t.Fatalf("after the readmission: driver %v, blocked %v", s.drv.held, s.bl.blocked)
		}
	})
}

// A block left by an earlier agent (fail-closed: it outlived the agent that placed it).
type inheritRig struct {
	bl    *fakeBlocker
	drv   *fakeDriver
	table *atomic.Pointer[[]string]
	pub   *exactAppPublisher
	outl  []bool
}

func newInheritRig(t *testing.T, disarmOnExit, startApplied bool) *inheritRig {
	r := &inheritRig{bl: newFakeBlocker(), table: &atomic.Pointer[[]string]{}}
	r.bl.blocked[strings.ToLower(toolNT)] = true // the rows the dead agent placed
	empty := []string{}
	r.table.Store(&empty)
	r.drv = &fakeDriver{table: r.table, held: []string{toolNT}} // the driver kept the dead agent's table
	prevB, prevL := newPathBlocker, pathBlocksLeftBehind
	newPathBlocker = func(outlive bool) pathBlocker { r.outl = append(r.outl, outlive); return r.bl }
	pathBlocksLeftBehind = func() ([]string, error) { return []string{toolNT}, nil }
	t.Cleanup(func() { newPathBlocker, pathBlocksLeftBehind = prevB, prevL })
	if startApplied {
		r.drv.held = nil // the capture's first write (empty) went through before the resolver started
	}
	r.pub = newResolverPublisher(captureConfig{verifiedExactApps: r.table, disarmOnAgentExit: disarmOnExit}, newVerifiedAppStore(), r.drv.write, startApplied)
	return r
}

func TestABlockLeftByADeadAgentLiftsOnTheFirstAcceptedWrite(t *testing.T) {
	t.Run("the restart's first write was accepted", func(t *testing.T) {
		r := newInheritRig(t, false, true)
		if got := connection(r.drv, r.bl, toolNT); got != "edge" || len(r.bl.blocked) != 0 {
			t.Fatalf("after an accepted first write: %s, blocked %v", got, r.bl.blocked)
		}
	})
	t.Run("the first write was not applied", func(t *testing.T) {
		r := newInheritRig(t, false, false)
		if got := connection(r.drv, r.bl, toolNT); got != "refused" {
			t.Fatalf("before any write was accepted: %s, want refused", got)
		}
		// The table is the same as the one the capture wrote, yet the sweep must write it, or the block stays.
		r.drv.failing = 1
		if err := r.pub.publish(); err == nil || connection(r.drv, r.bl, toolNT) != "refused" {
			t.Fatalf("a failed write: %v, %s", err, connection(r.drv, r.bl, toolNT))
		}
		write := r.pub.write
		r.pub.write = func() (bool, error) { return false, nil } // capture disarmed or closed: not applied
		if err := r.pub.publish(); err == nil || connection(r.drv, r.bl, toolNT) != "refused" {
			t.Fatalf("a write not applied: %v, %s", err, connection(r.drv, r.bl, toolNT))
		}
		r.pub.write = write
		writes := r.drv.writes
		if err := r.pub.publish(); err != nil || r.drv.writes != writes+1 {
			t.Fatalf("the accepted write: %v (writes %d->%d)", err, writes, r.drv.writes)
		}
		if got := connection(r.drv, r.bl, toolNT); got != "edge" || len(r.bl.blocked) != 0 {
			t.Fatalf("after the accepted write: %s, blocked %v", got, r.bl.blocked)
		}
	})
}

func TestTheBlocksOutliveTheAgentOnlyWhenFailClosed(t *testing.T) {
	if r := newInheritRig(t, false, true); len(r.outl) != 1 || !r.outl[0] {
		t.Fatalf("fail-closed: blocker made with outliveAgent=%v, want true", r.outl)
	}
	if r := newInheritRig(t, true, true); len(r.outl) != 1 || r.outl[0] {
		t.Fatalf("fail-open: blocker made with outliveAgent=%v, want false", r.outl)
	}
}
