//go:build windows

package failclosedhold

import (
	"errors"
	"testing"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/wfpstate"
)

// ★ T1/T3 (twelfth review): the shared lift decision, on stand-ins only — this machine's WFP is never touched.
func TestLiftHeldLiftsOnlyWithNoInstallerSteeringConfirmedAndThePinItsOwn(t *testing.T) {
	saved := []any{readDriver, installerRunning, pinnedNow, pinOwnerNow, releaseNow}
	defer func() {
		readDriver = saved[0].(func() wfpstate.Reading)
		installerRunning = saved[1].(func() bool)
		pinnedNow = saved[2].(func() (bool, error))
		pinOwnerNow = saved[3].(func() string)
		releaseNow = saved[4].(func() (bool, error))
	}()
	steering := wfpstate.Reading{Present: true, Known: true, State: wfpstate.State{Armed: true, OwnerPresent: true, ProxyPID: 7}}
	type world struct {
		installer bool
		driver    wfpstate.Reading
		pinned    bool
		pinErr    error
		owner     string
	}
	for _, c := range []struct {
		name  string
		w     world
		asker string
		lift  bool
	}{
		{"everything confirmed, no pin", world{driver: steering}, "", true},
		{"this change's pin", world{driver: steering, pinned: true, owner: "T"}, "T", true},
		{"an installer is running (_MSIExecute held)", world{installer: true, driver: steering}, "T", false},
		{"another change's pin", world{driver: steering, pinned: true, owner: "U"}, "T", false},
		{"a pin and no owner of its own", world{driver: steering, pinned: true, owner: "U"}, "", false},
		{"the pin cannot be read", world{driver: steering, pinErr: errors.New("rpc")}, "T", false},
		{"steering not confirmed", world{driver: wfpstate.Reading{Present: true, Known: true}}, "", false},
		{"no driver", world{driver: wfpstate.Reading{Known: true}}, "", false},
	} {
		released := 0
		readDriver = func() wfpstate.Reading { return c.w.driver }
		installerRunning = func() bool { return c.w.installer }
		pinnedNow = func() (bool, error) { return c.w.pinned, c.w.pinErr }
		pinOwnerNow = func() string { return c.w.owner }
		releaseNow = func() (bool, error) { released++; return true, nil }
		lifted, why, err := LiftHeld(c.asker)
		if err != nil || lifted != c.lift || why == "" || (released == 1) != c.lift {
			t.Errorf("%s: lifted=%v released=%d why=%q err=%v, want lift=%v", c.name, lifted, released, why, err, c.lift)
		}
	}
}
