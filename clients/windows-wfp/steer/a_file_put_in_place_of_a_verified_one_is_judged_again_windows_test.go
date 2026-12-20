//go:build windows

package main

import (
	"testing"
	"time"
)

// The driver bypasses by path alone. Once a path passed, a different file put at that path must not inherit the
// bypass: before the next launch is released (and on every other path that consults the table), the old entry
// is withdrawn from the driver and the new file is judged on its own.

const (
	toolWin32 = `C:\Apps\tool.exe`
	toolNT    = `\Device\HarddiskVolume3\Apps\tool.exe`
)

var toolAtNT = creationPath(toolNT)

// placeFile puts one version of tool.exe at the path: the Win32 and the NT forms name the same file.
func placeFile(f *fakeFiles, b *appBypass, st fileStamp, signed bool) {
	f.set(toolWin32, st)
	f.set(toolAtNT, st)
	f.prime(b, toolWin32, sigResult{valid: signed})
	f.prime(b, toolAtNT, sigResult{valid: signed})
}

type tablePath struct {
	name   string
	decide func(b *appBypass, rules []string, s *verifiedAppStore, withdraw func()) bool
}

func tablePaths() []tablePath {
	now := time.Unix(1_800_000_000, 0)
	return []tablePath{
		{"periodic scan", func(b *appBypass, rules []string, s *verifiedAppStore, withdraw func()) bool {
			prev := runningImages
			runningImages = func() []runningImage { return []runningImage{{win32: toolWin32, nt: toolNT}} }
			defer func() { runningImages = prev }()
			e0, before := s.get(toolNT)
			scanRunningIntoStore(b, rules, s, now, noErr(withdraw))
			e1, after := s.get(toolNT)
			return after && (!before || e1.stamp != e0.stamp) // (re)admitted in this call
		}},
		{"learn-on-steer", func(b *appBypass, rules []string, s *verifiedAppStore, withdraw func()) bool {
			ok, _ := learnFromSteeredFlow(b, rules, s, steeredApp{win32: toolWin32, nt: toolNT}, now, noErr(withdraw))
			return ok
		}},
		{"process creation", func(b *appBypass, rules []string, s *verifiedAppStore, withdraw func()) bool {
			ok, _ := admitCreatedProcess(b, rules, s, toolWin32, toolNT, now, noErr(withdraw))
			return ok
		}},
	}
}

// noErr adapts a counting callback to the withdrawal's signature (a withdrawal the driver confirms).
func noErr(f func()) func() error {
	if f == nil {
		return nil
	}
	return func() error { f(); return nil }
}

func inTable(s *verifiedAppStore) bool {
	for _, p := range s.list() {
		if p == toolNT {
			return true
		}
	}
	return false
}

func TestAReplacedFileLosesTheBypassBeforeItRuns(t *testing.T) {
	rules := []string{"signed:tool.exe"}
	cases := []struct {
		name   string
		second fileStamp
		unread bool
	}{
		{"another file at the path", stampN(2), false},
		{"the same file number, a later change (time and size could be set back; the USN cannot)", fileStamp{volume: 7, id: stampN(1).id, usn: stampN(1).usn + 1}, false},
		{"the file cannot be identified", fileStamp{}, true},
	}
	for _, p := range tablePaths() {
		for _, c := range cases {
			t.Run(p.name+"/"+c.name, func(t *testing.T) {
				f := useFakeFiles(t)
				b := newMatcher()
				s := newVerifiedAppStore()
				placeFile(f, b, stampN(1), true)
				if !p.decide(b, rules, s, nil) || !inTable(s) {
					t.Fatal("the signed file was not admitted the first time")
				}
				// Put an unsigned file at the same path.
				if c.unread {
					f.cannotRead(toolWin32)
					f.cannotRead(toolAtNT)
				} else {
					placeFile(f, b, c.second, false)
				}
				withdrawn, stillThere := 0, false
				readmitted := p.decide(b, rules, s, func() { withdrawn++; stillThere = inTable(s) })
				if withdrawn == 0 {
					t.Fatal("the old entry was not withdrawn from the driver")
				}
				if stillThere {
					t.Fatal("the table pushed at the withdrawal still held the path")
				}
				if readmitted || inTable(s) {
					t.Fatal("the unsigned replacement was admitted")
				}
			})
		}
	}
}

func TestTheSameFileKeepsItsEarlierVerdict(t *testing.T) {
	rules := []string{"signed:tool.exe"}
	for _, p := range tablePaths() {
		t.Run(p.name, func(t *testing.T) {
			f := useFakeFiles(t)
			b := newMatcher()
			s := newVerifiedAppStore()
			placeFile(f, b, stampN(1), true)
			if !p.decide(b, rules, s, nil) {
				t.Fatal("not admitted the first time")
			}
			// Were the file judged again, it would now fail: the earlier verdict must be what is used.
			f.prime(b, toolWin32, sigResult{valid: false})
			f.prime(b, toolAtNT, sigResult{valid: false})
			withdrawn := 0
			p.decide(b, rules, s, func() { withdrawn++ })
			if withdrawn != 0 || !inTable(s) {
				t.Fatalf("the same file was judged again (withdrawn %d times, in table %v)", withdrawn, inTable(s))
			}
		})
	}
}

// A replacement that passes on its own goes back into the table, after the withdrawal.
func TestASignedReplacementIsAdmittedAgain(t *testing.T) {
	rules := []string{"signed:tool.exe"}
	for _, p := range tablePaths() {
		t.Run(p.name, func(t *testing.T) {
			f := useFakeFiles(t)
			b := newMatcher()
			s := newVerifiedAppStore()
			placeFile(f, b, stampN(1), true)
			p.decide(b, rules, s, nil)
			placeFile(f, b, stampN(3), true)
			withdrawn := 0
			if !p.decide(b, rules, s, func() { withdrawn++ }) || withdrawn != 1 || !inTable(s) {
				t.Fatalf("readmission: withdrawn %d, in table %v", withdrawn, inTable(s))
			}
			if e, _ := s.get(toolNT); !e.stampOK || e.stamp != stampN(3) {
				t.Fatalf("the entry stands for %+v, want the new file's stamp", e.stamp)
			}
		})
	}
}

func TestTheSignatureCacheIsForOneVersionOfAFile(t *testing.T) {
	f := useFakeFiles(t)
	b := newMatcher()
	const path = `c:\apps\nowhere\tool.exe` // no such file: a real check fails, a cached result would pass
	f.set(path, stampN(1))
	f.prime(b, path, sigResult{valid: true})
	if !b.matchAppRule("signed:tool.exe", path, "tool.exe") {
		t.Fatal("the cached result for this version was not used")
	}
	f.set(path, fileStamp{volume: 7, id: stampN(1).id, usn: stampN(1).usn + 1})
	if b.matchAppRule("signed:tool.exe", path, "tool.exe") {
		t.Fatal("a cached result was used for a changed file")
	}
	f.set(path, stampN(1))
	f.prime(b, path, sigResult{valid: true})
	f.cannotRead(path)
	if b.matchAppRule("signed:tool.exe", path, "tool.exe") {
		t.Fatal("a cached result was used for a file that cannot be identified")
	}
}
