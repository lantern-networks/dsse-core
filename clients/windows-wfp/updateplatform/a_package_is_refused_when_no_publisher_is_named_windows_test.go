//go:build windows

package updateplatform

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// The last line behind the tick: immediately before msiexec, a device that names no usable publisher refuses the
// package, whatever the package is (0.5.2). It used to return a note and let the install go ahead.
func TestAPackageIsRefusedWhenNoPublisherIsNamed(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "dsse-agent.msi")
	for _, publisher := range []string{"", "subject:", "thumbprint:not-a-hash", "Lantern Networks, Inc."} {
		note, err := VerifyPublisher(pkg, ParsePublisherRequirement(publisher))
		if err == nil {
			t.Fatalf("%q: the package was let through with the note %q", publisher, note)
		}
		if errors.Is(err, ErrPublisherUntrusted) {
			t.Fatalf("%q: the refusal blames the package, not this device's configuration: %v", publisher, err)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "reinstall") {
			t.Fatalf("%q: the refusal does not say what to do: %v", publisher, err)
		}
	}
}
