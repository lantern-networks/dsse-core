//go:build windows

package main

import (
	"fmt"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/failclosedhold"
)

// liftFailClosedHold removes the installer's fail-closed hold (package failclosedhold) once this agent's
// redirect is armed.
//
// The installer places the hold on a fail-closed endpoint before it takes the running version down, so that
// nothing leaves the machine uninspected while no agent is steering it. The first moment that guarantee is
// carried by something else is here: the redirect is armed and the listeners behind it exist. Lifting it any
// earlier reopens the window; never lifting it would leave every steer exclusion (the passthrough names, the
// excluded applications) blocked for good, because the hold admits nothing but loopback and this binary.
//
// On a machine that was never upgraded there is nothing to lift, and that is said once, quietly.
func liftFailClosedHold(when string) {
	// ★ Not while the installer has pinned it (a rollback in progress): see failclosedhold.PinKey.
	found, pinned, err := failclosedhold.ReleaseUnlessPinned()
	switch {
	case pinned:
		fmt.Printf("fail_closed_hold: kept %s — the installer pinned it while it rolls a version change back; "+
			"the installer removes the pin when the rollback is over\n", when)
	case err != nil:
		fmt.Printf("fail_closed_hold: ★ could NOT lift the installer's hold %s: %v — this machine stays closed to "+
			"everything except loopback and this agent until it is lifted (dsse-steer --mode recover, or "+
			"uninstall)\n", when, err)
	case found:
		fmt.Printf("fail_closed_hold: lifted %s — the installer held this fail-closed endpoint closed while the "+
			"agent was replaced; steering now carries that guarantee\n", when)
	default:
		fmt.Printf("fail_closed_hold: none present %s\n", when)
	}
}
