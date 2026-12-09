//go:build windows

package updateplatform

import (
	"errors"
	"testing"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// A refusal before the installer is marked as one that changed nothing only when the hold reads back absent and
// unpinned. A hold left in place, or an answer that cannot be read, keeps the ordinary count.
func TestOnlyARefusalThatLeftNoHoldIsMarkedUnchanged(t *testing.T) {
	savedPresent, savedPinned := holdPresent, holdPinned
	defer func() { holdPresent, holdPinned = savedPresent, savedPinned }()
	cause := errors.New("refusing to install 0.5.4: the fail-closed hold could not be placed")

	cases := []struct {
		name    string
		filters int
		ferr    error
		pinned  bool
		perr    error
		want    bool
	}{
		{"no hold, no pin", 0, nil, false, nil, true},
		{"hold left", 8, nil, false, nil, false},
		{"pin left", 0, nil, true, nil, false},
		{"hold unreadable", 0, errors.New("engine"), false, nil, false},
		{"pin unreadable", 0, nil, false, errors.New("engine"), false},
	}
	for _, c := range cases {
		holdPresent = func() (int, bool, error) { return c.filters, c.filters > 0, c.ferr }
		holdPinned = func() (bool, error) { return c.pinned, c.perr }
		err := markIfNothingLeft(cause)
		if got := agentupdate.LeftNothingChanged(err); got != c.want {
			t.Errorf("%s: marked=%v, want %v", c.name, got, c.want)
		}
		if !errors.Is(err, cause) {
			t.Errorf("%s: the cause was lost", c.name)
		}
	}
	if markIfNothingLeft(nil) != nil {
		t.Fatal("nil must stay nil")
	}
}
