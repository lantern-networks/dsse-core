// last_input.go — reading a session's last input through a reporter the updater starts inside that session.
//
// ★ 0.5.2 B8 (2026-12-19). The terminal-services LastInputTime is not maintained for the console session (measured
// on win-dev-1 again on 12-19: "session 1 … unlocked idle=unknown"), so a rollout plan with require_idle_minutes > 0
// waited for its deadline on every Windows endpoint. GetLastInputInfo answers it, but only for the session of the
// process that calls it, and the service runs in session 0.
//
// So the updater starts its own image (--report-last-input) in each user session, as SYSTEM, and reads one line
// back through a pipe only that child holds. The service decides which session the reading belongs to — the one it
// put the child in, confirmed by asking the OS which session the child runs in — and the line carries only the
// idle time, never a session. A user cannot alter a SYSTEM process or the administrator-only image, and nothing a
// process in another session writes is read. A session where the reporter cannot be started or does not answer
// stays unknown, as before: no value is made up.
//
// This file is the part that is not Windows-specific: the reporter's line and how it is read.
package updateplatform

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ReportLastInputFlag is the updater's flag that makes it the reporter.
const ReportLastInputFlag = "report-last-input"

// lastInputPrefix starts the reporter's one line.
const lastInputPrefix = "dsse-last-input idle_ms="

// formatLastInput is the reporter's line.
func formatLastInput(idleMS uint32) string { return fmt.Sprintf("%s%d\n", lastInputPrefix, idleMS) }

// parseLastInput reads the reporter's output: exactly one line, the prefix and a number of milliseconds no longer
// than this machine has been running. Anything else is unknown.
func parseLastInput(out string, uptime time.Duration) (time.Duration, bool) {
	line := strings.TrimRight(out, "\r\n")
	if !strings.HasPrefix(line, lastInputPrefix) { // what follows must be digits only, so a second line fails too
		return 0, false
	}
	ms, err := strconv.ParseUint(strings.TrimPrefix(line, lastInputPrefix), 10, 32)
	if err != nil {
		return 0, false
	}
	idle := time.Duration(ms) * time.Millisecond
	if idle > uptime {
		return 0, false
	}
	return idle, true
}

// withReporterIdle fills in the idle time of the sessions the terminal-services API could not give one for, from
// the reporter started in each. A session whose reporter gives nothing stays unknown.
func withReporterIdle(readings []sessionReading, report func(sessionID uint32) (time.Duration, bool)) []sessionReading {
	for i := range readings {
		if readings[i].IdleKnown {
			continue
		}
		if idle, ok := report(readings[i].SessionID); ok {
			readings[i].IdleFor, readings[i].IdleKnown = idle, true
		}
	}
	return readings
}
