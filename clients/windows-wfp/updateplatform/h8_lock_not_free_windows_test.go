//go:build windows

package updateplatform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// ★ 0.5.2 H8 (sixteenth review, P2): a hold lock that is not free — another change's keeper holds it while its
// installer runs — stops this attempt before it has touched anything. That is marked as having changed nothing, so
// a fail-closed endpoint that kept steering does not spend its attempts on a busy lock; the placement is never
// called and nothing is lifted.
func TestALockThatIsNotFreeIsNotCountedAgainstTheVersion(t *testing.T) {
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
	var called []string
	holdLock = func(time.Duration) (func(), error) {
		called = append(called, "lock")
		return nil, errors.New("failclosedhold: the hold lock was not free in time")
	}
	holdBeforeDisarm = func(string, string, string) error { called = append(called, "hold"); return nil }
	// Another change's hold is in place while its installer runs: it is not this attempt's doing.
	holdPresent = func() (int, bool, error) { return 8, true, nil }
	holdPinned = func() (bool, error) { return true, nil }
	liftHeld = func(string) (bool, string, error) { called = append(called, "lift"); return false, "", nil }

	p := &Platform{SteerExe: steer}
	_, _, err := p.holdBeforeInstaller()
	if err == nil || !agentupdate.LeftNothingChanged(err) {
		t.Fatalf("a busy lock must be marked as having changed nothing: err=%v", err)
	}
	// Execute wraps the refusal; the mark must survive it.
	if !agentupdate.LeftNothingChanged(fmt.Errorf("refusing to install 0.5.2: %w", err)) {
		t.Fatal("the mark does not survive Execute's wrapping")
	}
	if len(called) != 1 || called[0] != "lock" {
		t.Fatalf("calls %v: with no lock, nothing may be placed or lifted", called)
	}
}

// H8: the agent binary not found is also before anything is touched.
func TestNoAgentBinaryIsNotCountedAgainstTheVersion(t *testing.T) {
	saved := holdLock
	defer func() { holdLock = saved }()
	locked := false
	holdLock = func(time.Duration) (func(), error) { locked = true; return func() {}, nil }
	p := &Platform{SteerExe: filepath.Join(t.TempDir(), "missing", "dsse-steer.exe")}
	_, _, err := p.holdBeforeInstaller()
	if err == nil || !agentupdate.LeftNothingChanged(err) {
		t.Fatalf("a missing agent binary must be marked as having changed nothing: err=%v", err)
	}
	if locked {
		t.Fatal("the lock was taken although the agent binary is missing")
	}
}
