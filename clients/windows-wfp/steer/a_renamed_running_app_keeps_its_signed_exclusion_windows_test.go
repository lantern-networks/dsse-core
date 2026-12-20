//go:build windows

package main

import (
	"testing"
	"time"
)

// A self-updating app renames its running image ("tool.exe" -> "tool.exe.old.1.42") and starts the new version
// under the old name. The running process keeps opening connections, and WFP keeps classifying them under the
// path the process was created with (measured 2026-12-15). signed:tool.exe must keep matching that process: by
// the name it was started with, still on a valid signature of the file it runs now.

const (
	renamedWin32   = `C:\Apps\tool.exe.old.1.42`              // the file the running process has now
	createdNT      = `\Device\HarddiskVolume3\Apps\tool.exe`  // the path it was created with (its ALE_APP_ID)
	otherNT        = `\Device\HarddiskVolume3\Apps\other.exe` // a process created under another name
	atCreationPath = `\\?\GLOBALROOT` + createdNT
)

type renameWorld struct {
	runningSigned  bool // the renamed running file carries a valid signature
	fileAtCreation int  // 0: nothing at the creation path, 1: the same file, 2: a different signed file, 3: a different unsigned file
}

// install stands in for the file system and primes the matcher's signature cache until the test ends.
func (w renameWorld) install(t *testing.T, b *appBypass) {
	t.Helper()
	f := useFakeFiles(t)
	f.set(renamedWin32, stampN(1))
	switch w.fileAtCreation {
	case 0:
		f.absent(atCreationPath)
	case 1:
		f.set(atCreationPath, stampN(1)) // the same version of the same file
	default:
		f.set(atCreationPath, stampN(2))
	}
	f.prime(b, renamedWin32, sigResult{valid: w.runningSigned})
	switch w.fileAtCreation {
	case 2:
		f.prime(b, atCreationPath, sigResult{valid: true})
	case 3:
		f.prime(b, atCreationPath, sigResult{valid: false})
	}
}

func newMatcher() *appBypass { return &appBypass{sigCache: map[string]sigResult{}} }

func TestSignedMatchesTheNameAProcessWasStartedWith(t *testing.T) {
	useFakeFiles(t)
	b := newMatcher()
	b.sigCache[`c:\apps\tool.exe.old.1.42`] = sigResult{valid: true}
	b.sigCache[`c:\apps\unsigned.exe.old.1.42`] = sigResult{valid: false}
	cases := []struct {
		name                    string
		rule, path, base, start string
		want                    bool
	}{
		{"only the start name matches", "signed:tool.exe", `c:\apps\tool.exe.old.1.42`, "tool.exe.old.1.42", "tool.exe", true},
		{"the current name still matches", "signed:tool.exe.old.1.42", `c:\apps\tool.exe.old.1.42`, "tool.exe.old.1.42", "tool.exe", true},
		{"neither name matches", "signed:other.exe", `c:\apps\tool.exe.old.1.42`, "tool.exe.old.1.42", "tool.exe", false},
		{"the start name matches but the signature is not valid", "signed:unsigned.exe", `c:\apps\unsigned.exe.old.1.42`, "unsigned.exe.old.1.42", "unsigned.exe", false},
		{"the current name matches but the signature is not valid", "signed:unsigned.exe.old.1.42", `c:\apps\unsigned.exe.old.1.42`, "unsigned.exe.old.1.42", "unsigned.exe", false},
		{"no start name known", "signed:tool.exe", `c:\apps\tool.exe.old.1.42`, "tool.exe.old.1.42", "", false},
		{"an empty rule never matches", "signed:", `c:\apps\tool.exe.old.1.42`, "tool.exe.old.1.42", "", false},
	}
	for _, c := range cases {
		if got := b.matchAppRuleAs(c.rule, c.path, c.base, c.start); got != c.want {
			t.Errorf("%s: matchAppRuleAs(%q) = %v, want %v", c.name, c.rule, got, c.want)
		}
	}
}

// The key pushed to the driver is the creation path, and it covers every process created from it. A different
// file now at that path must satisfy a rule by itself.
func TestARenameDoesNotLendItsSignatureToTheFileNowAtTheOldPath(t *testing.T) {
	cases := []struct {
		name string
		w    renameWorld
		want bool
	}{
		{"nothing at the old path", renameWorld{runningSigned: true, fileAtCreation: 0}, true},
		{"the old path is the running file (not renamed)", renameWorld{runningSigned: true, fileAtCreation: 1}, true},
		{"a different signed file of that name at the old path", renameWorld{runningSigned: true, fileAtCreation: 2}, true},
		{"a different unsigned file at the old path", renameWorld{runningSigned: true, fileAtCreation: 3}, false},
		{"the running file is not signed", renameWorld{runningSigned: false, fileAtCreation: 2}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := newMatcher()
			c.w.install(t, b)
			if got := verifyAgainstRules(b, []string{"signed:tool.exe"}, renamedWin32, createdNT); got != c.want {
				t.Errorf("verifyAgainstRules = %v, want %v", got, c.want)
			}
		})
	}
}

// Each of the three ways an image reaches the driver's table must accept the start name, reject a process whose
// names both differ, and reject an invalid signature.
func TestEveryPathAdmitsARenamedSignedProcess(t *testing.T) {
	type path struct {
		name  string
		admit func(b *appBypass, rules []string, s *verifiedAppStore, win32, nt string) bool
	}
	now := time.Unix(1_800_000_000, 0)
	paths := []path{
		{"periodic scan", func(b *appBypass, rules []string, s *verifiedAppStore, win32, nt string) bool {
			prev := runningImages
			runningImages = func() []runningImage { return []runningImage{{win32: win32, nt: nt}} }
			defer func() { runningImages = prev }()
			scanRunningIntoStore(b, rules, s, now, nil)
			return len(s.list()) == 1
		}},
		{"learn-on-steer", func(b *appBypass, rules []string, s *verifiedAppStore, win32, nt string) bool {
			ok, _ := learnFromSteeredFlow(b, rules, s, steeredApp{win32: win32, nt: nt}, now, nil)
			return ok
		}},
		{"process creation", func(b *appBypass, rules []string, s *verifiedAppStore, win32, nt string) bool {
			ok, _ := admitCreatedProcess(b, rules, s, win32, nt, now, nil)
			return ok
		}},
	}
	cases := []struct {
		name  string
		w     renameWorld
		rule  string
		nt    string
		admit bool
	}{
		{"started as tool.exe, renamed, signed", renameWorld{runningSigned: true, fileAtCreation: 0}, "signed:tool.exe", createdNT, true},
		{"started under another name", renameWorld{runningSigned: true, fileAtCreation: 0}, "signed:tool.exe", otherNT, false},
		{"started as tool.exe, renamed, not signed", renameWorld{runningSigned: false, fileAtCreation: 0}, "signed:tool.exe", createdNT, false},
	}
	for _, p := range paths {
		for _, c := range cases {
			t.Run(p.name+"/"+c.name, func(t *testing.T) {
				b := newMatcher()
				c.w.install(t, b)
				s := newVerifiedAppStore()
				if got := p.admit(b, []string{c.rule}, s, renamedWin32, c.nt); got != c.admit {
					t.Fatalf("admitted = %v, want %v", got, c.admit)
				}
				if c.admit {
					if l := s.list(); len(l) != 1 || l[0] != c.nt {
						t.Fatalf("the driver's table holds %v, want the creation path %q (what WFP compares)", l, c.nt)
					}
				}
			})
		}
	}
}
