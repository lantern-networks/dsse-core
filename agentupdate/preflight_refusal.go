package agentupdate

import (
	"fmt"
	"strings"
	"time"
)

// PreflightRefusals is implemented by a platform whose installer can REFUSE before it changes anything and leave
// a record saying so. It is optional and found by a type assertion: a platform without it (Windows) is asked
// nothing, and an installer there that ran and did not land counts against its version exactly as before.
//
// ★ A CONDITION OF THE DEVICE IS NOT A FAULT OF THE RELEASE. Execute hands the installer over detached, so the
// runner learns what happened only from the version running afterwards, and an installer that did not land is
// counted (installerRanAndDidNotLand) — three times poisons the version. On macOS the package's preinstall
// refuses, changing nothing, on a Mac with too many system extensions waiting for a restart, or whose packet
// filter does not have the main ruleset macOS ships. Counted, those poisoned a healthy release on a Mac that only
// needed a restart or its pf.conf put back, and the retry an administrator would press could not change that.
type PreflightRefusals interface {
	// PreflightRefusal reports the installer's own record that it refused target before changing anything, and
	// the short code of the condition. ok is false when there is no record, when it cannot be trusted, when it
	// names another release, or when it is older than since — the moment this attempt began changing the machine.
	// A record that cannot be bound to THIS attempt must never excuse it.
	PreflightRefusal(target string, since time.Time) (code string, ok bool)
	// ClearPreflightRefusal removes the record, read or not, so it cannot excuse a later attempt. A record that is
	// already gone is not an error.
	ClearPreflightRefusal() error
}

// installerRefusedBeforeChangingAnything returns why an interrupted attempt that would otherwise be counted is
// not, or "" when nothing excuses it.
//
// Asked only of an attempt installerRanAndDidNotLand would count, and bound to it twice: by the release it was
// installing and by the moment the installer was handed over (InFlightSince, not AttemptStartedAt — an attempt
// can be recorded hours before anything runs, and a refusal from that gap belongs to an earlier installer). A
// journal that cannot say when its installer began has nothing to bind a record to, so it is not excused.
func installerRefusedBeforeChangingAnything(j *Journal, p Platform) string {
	pr, ok := p.(PreflightRefusals)
	if !ok {
		return ""
	}
	since := j.installStarted()
	if since.IsZero() {
		return ""
	}
	code, refused := pr.PreflightRefusal(j.TargetVersion, since)
	code = strings.TrimSpace(code)
	if !refused || code == "" {
		return ""
	}
	return fmt.Sprintf("The installer for %s refused before changing anything (%s): a condition of this device, "+
		"not a fault of the release, so it is NOT counted against %s; the next pass tries again", j.TargetVersion,
		code, j.TargetVersion)
}

// clearPreflightRefusal removes the installer's refusal record on a platform that keeps one.
func clearPreflightRefusal(p Platform) error {
	if pr, ok := p.(PreflightRefusals); ok {
		return pr.ClearPreflightRefusal()
	}
	return nil
}
