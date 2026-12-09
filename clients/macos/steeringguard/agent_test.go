package steeringguard

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestTheAgentIsPutBackOnlyOnceASessionAndTheGuardHaveSettled(t *testing.T) {
	cases := []struct {
		loaded          bool
		session, guard_ time.Duration
		want            bool
	}{
		{false, 2 * time.Minute, 2 * time.Minute, true},
		{true, 2 * time.Minute, 2 * time.Minute, false},
		{false, 30 * time.Second, 2 * time.Minute, false}, // macOS is loading it at login
		{false, 2 * time.Minute, 30 * time.Second, false}, // the guard was just (re)started, as around an upgrade
		{false, AgentSettle, AgentSettle, true},
	}
	for _, c := range cases {
		if got := RestoresTheAgent(c.loaded, c.session, c.guard_); got != c.want {
			t.Errorf("loaded=%v session=%v guard=%v: %v, want %v", c.loaded, c.session, c.guard_, got, c.want)
		}
	}
}

func TestSignedInSessionsAreReadFromPs(t *testing.T) {
	ps := "    0  1-02:03:04 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow\n" +
		"  501     12:34 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow\n" +
		"  502  02:00:01 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow\n" +
		"  501     00:05 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow\n" +
		"  503     99:99 /usr/bin/not-loginwindow\n" +
		"  504     xx:yy /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow\n" +
		"  505     10:00 /Applications/My App.app/Contents/MacOS/loginwindow\n"
	got := SignedInSessions(ps)
	// 505 runs a program that is only NAMED loginwindow: not a session.
	want := []Session{{501, 12*time.Minute + 34*time.Second}, {502, 2*time.Hour + time.Second}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
}

func TestElapsedTime(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"00:05": 5 * time.Second, "12:34": 12*time.Minute + 34*time.Second, "01:00:00": time.Hour,
		"3-00:00:01": 72*time.Hour + time.Second,
	} {
		if got, err := ElapsedTime(in); err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "5", "1:2:3:4", "a:b", "-1:00", "x-00:01", "1-"} {
		if got, err := ElapsedTime(in); err == nil {
			t.Errorf("%q read as %v", in, got)
		}
	}
}

// On a Mac, the session of the person running this is found in the real ps output.
func TestThisMacsOwnSessionIsFound(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("loginwindow is the Mac's")
	}
	out, err := exec.Command("/bin/ps", "-axo", "uid=,etime=,comm=").Output()
	if err != nil {
		t.Fatal(err)
	}
	sessions := SignedInSessions(string(out))
	if len(sessions) == 0 {
		t.Skip("nobody is signed in at this Mac's console (a build machine)")
	}
	for _, s := range sessions {
		if s.UID == os.Getuid() && s.Age > 0 {
			return
		}
	}
	t.Logf("sessions %+v do not include uid %d (not signed in at the console)", sessions, os.Getuid())
}
