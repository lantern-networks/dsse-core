package steeringguard

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// agent.go — the agent app's login item stays in every signed-in session.
//
// The agent app (a LaunchAgent in each signed-in session) restarts the tunnel when the extension stops and opens
// that session's sign-in pages. A person who is not an administrator could take it out of their own session
// with `launchctl bootout` (or `launchctl disable`), and it stayed out until their next login (found 2026-11-25:
// "only an administrator stops DSSE" is the design). With this guard closing the Mac while the extension is
// gone, taking the app out no longer lets traffic out unsteered, but it does leave the Mac closed with nothing
// to bring the extension back, and the person's sign-in pages unopened. So the guard, which is root, puts it
// back.
//
// Not while a session is starting or the guard itself has just started: macOS loads the item at login, and the
// package's own scripts take it out and put it back around an upgrade (the preinstall stops this guard first).

// AgentSettle is how long a session, and the guard, must have existed before a missing item is put back.
const AgentSettle = time.Minute

// RestoresTheAgent says whether the agent's login item, found not loaded in a session, is put back now.
func RestoresTheAgent(loaded bool, sessionAge, guardAge time.Duration) bool {
	return !loaded && sessionAge >= AgentSettle && guardAge >= AgentSettle
}

// Session is a signed-in person: the user id their loginwindow runs as, and how long it has run.
type Session struct {
	UID int
	Age time.Duration
}

// loginWindow is the system's own; a program of the same name anywhere else is not a session.
const loginWindow = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"

// SignedInSessions reads `ps -axo uid=,etime=,comm=`: one session per user id whose loginwindow is running (fast
// user switching keeps several), aged by the oldest of them. root's loginwindow (the login screen) is no one.
func SignedInSessions(ps string) []Session {
	byUID := map[int]time.Duration{}
	var order []int
	for _, line := range strings.Split(ps, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || strings.Join(fields[2:], " ") != loginWindow {
			continue
		}
		uid, err := strconv.Atoi(fields[0])
		if err != nil || uid <= 0 {
			continue
		}
		age, err := ElapsedTime(fields[1])
		if err != nil {
			continue
		}
		if previous, ok := byUID[uid]; !ok {
			order = append(order, uid)
			byUID[uid] = age
		} else if age > previous {
			byUID[uid] = age
		}
	}
	out := make([]Session, 0, len(order))
	for _, uid := range order {
		out = append(out, Session{UID: uid, Age: byUID[uid]})
	}
	return out
}

// ElapsedTime reads ps's etime: [[dd-]hh:]mm:ss.
func ElapsedTime(s string) (time.Duration, error) {
	days := 0
	if day, rest, ok := strings.Cut(s, "-"); ok {
		d, err := strconv.Atoi(day)
		if err != nil || d < 0 {
			return 0, fmt.Errorf("etime %q", s)
		}
		days, s = d, rest
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, fmt.Errorf("etime %q", s)
	}
	total := 0
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("etime %q", s)
		}
		total = total*60 + n
	}
	return time.Duration(days)*24*time.Hour + time.Duration(total)*time.Second, nil
}
