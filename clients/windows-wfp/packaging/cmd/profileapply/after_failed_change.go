//go:build windows

package main

// after_failed_change.go — what happens to the fail-closed hold when a version change fails or is cancelled.
//
// ★ FIFTH REVIEW, P1-4 (2026-12-07). After a failed or cancelled change, the installer used to ask the version
// that came back whether it knew the hold, and LIFT the hold when it got no answer: 0.5.0 does not know the
// question, and a missing executable or a failed query took the same branch. The rollback leaves the services
// stopped, so at that moment nothing was steering, and lifting the hold let every application straight out of
// an endpoint the organization had made fail-closed.
//
// Now the hold is lifted after a failed change only when steering is confirmed to be back: the callout driver
// answers, its redirect is armed (not observe-only), and the agent that receives the redirected connections
// holds the owner handle. Anything else — no driver, a driver that does not answer, a redirect not armed, no
// agent behind it — keeps the hold. "No answer" is not "safe to open".
//
// A version that came back and predates the hold (0.5.0) cannot lift it: its agent and its --mode recover do
// not know it exists. So before the change starts, the installer places a copy of its own signed profileapply
// outside the product folder, where no rollback touches it, and an administrator lifts the hold with it:
//
//	& "$env:ProgramData\DSSE\fail-closed-hold\profileapply.exe" --release-fail-closed-hold
//
// The folder is SYSTEM and Administrators only, like the rollback store.

import (
	"fmt"
	"path/filepath"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/failclosedhold"
	"github.com/lantern-networks/dsse-core/clients/windows-wfp/wfpstate"
)

// liftAfterFailedChange decides whether the hold may be lifted after a failed or cancelled version change,
// from what the callout driver says right now.
func liftAfterFailedChange(r wfpstate.Reading) (lift bool, why string) {
	return failclosedhold.SteeringBack(r)
}

// holdReleaseToolDirName is the folder under %ProgramData%\DSSE that keeps the release tool.
const holdReleaseToolDirName = "fail-closed-hold"

// holdReleaseToolPath is where the installer keeps its copy of profileapply for lifting the hold.
func holdReleaseToolPath(dataDir string) string {
	return filepath.Join(dataDir, holdReleaseToolDirName, "profileapply.exe")
}

// holdReleaseCommand is what an administrator runs, in an elevated PowerShell, to lift the hold.
func holdReleaseCommand(tool string) string {
	return fmt.Sprintf(`& "%s" --release-fail-closed-hold`, tool)
}
