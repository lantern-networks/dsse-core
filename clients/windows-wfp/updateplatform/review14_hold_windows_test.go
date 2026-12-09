//go:build windows

package updateplatform

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// ★ FOURTEENTH REVIEW, R14-9: a placement that failed but left a hold is a change — counted, and the hold it left is
// handed to the shared decision under the lock (never with an owner, so another change's pin stays). A placement
// that left nothing is the only one marked as having changed nothing.
func TestAFailedPlacementThatLeftAHoldIsCountedAndHandedToTheSharedDecision(t *testing.T) {
	dir := t.TempDir()
	steer := filepath.Join(dir, "dsse-steer.exe")
	if err := os.WriteFile(steer, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := []any{holdLock, holdBeforeDisarm, holdPresent, holdPinned, liftHeld}
	defer func() {
		holdLock = saved[0].(func(time.Duration) (func(), error))
		holdBeforeDisarm = saved[1].(func(string, string, string) error)
		holdPresent = saved[2].(func() (int, bool, error))
		holdPinned = saved[3].(func() (bool, error))
		liftHeld = saved[4].(func(string) (bool, string, error))
	}()
	var order []string
	holdLock = func(time.Duration) (func(), error) {
		order = append(order, "lock")
		return func() { order = append(order, "unlock") }, nil
	}
	holdBeforeDisarm = func(string, string, string) error {
		order = append(order, "hold")
		return errors.New("owner not recorded")
	}
	holdPinned = func() (bool, error) { return false, nil }
	var liftedFor []string
	liftHeld = func(o string) (bool, string, error) {
		order = append(order, "lift")
		liftedFor = append(liftedFor, o)
		return true, "steering is back", nil
	}
	p := &Platform{SteerExe: steer}

	holdPresent = func() (int, bool, error) { return 8, true, nil }
	_, _, err := p.holdBeforeInstaller()
	if err == nil || agentupdate.LeftNothingChanged(err) {
		t.Fatalf("a hold was left, so the attempt changed the endpoint: err=%v marked=%v", err, agentupdate.LeftNothingChanged(err))
	}
	if got := strings.Join(order, ","); got != "lock,hold,lift,unlock" {
		t.Fatalf("order %s: the leftover hold must be handed to the shared decision while the lock is held", got)
	}
	if len(liftedFor) != 1 || liftedFor[0] != "" {
		t.Fatalf("lifted for %q: the shared decision must be asked with no owner, so it never lifts a pin", liftedFor)
	}
	if !strings.Contains(err.Error(), "lifted") {
		t.Fatalf("the refusal does not say the hold was lifted: %v", err)
	}

	order, liftedFor = nil, nil
	holdPresent = func() (int, bool, error) { return 0, false, nil }
	_, _, err = p.holdBeforeInstaller()
	if !agentupdate.LeftNothingChanged(err) {
		t.Fatalf("nothing was left, so it must not be counted: %v", err)
	}
	if len(liftedFor) != 0 {
		t.Fatal("nothing to lift, yet the shared decision was asked")
	}
}

// R14-9: Execute reads whether a hold is in place right after placing it, and a keeper that cannot be prepared
// after a hold was placed is counted even when the hold was lifted again.
func TestAKeeperFailureAfterAHoldWasPlacedIsCounted(t *testing.T) {
	b, err := os.ReadFile("platform_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)\nfunc \(p \*Platform\) Execute\(.*?\n\}\n`).Find(b)
	order := `(?s)defer unlock\(\)\s*(?://[^\n]*\s*)*placedHold := holdLeftBehind\(\)\s*` +
		`(?://[^\n]*\s*)*keeper, kerr := prepareHoldKeeper\(\)\s*if kerr != nil \{\s*refusal := refuseWithoutKeeper\(.*?\)\s*` +
		`if placedHold \{\s*return refusal\s*\}\s*return markIfNothingLeft\(refusal\)`
	if !regexp.MustCompile(order).Match(body) {
		t.Error("Execute does not count a keeper failure that follows a hold it placed")
	}
}
