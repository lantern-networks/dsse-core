package idpregistry

import (
	"strings"
	"testing"
)

// The device name an administrator types and the one in the device's certificate may differ in case.
func TestAnAssignmentHoldsWhateverTheCaseOfTheDeviceName(t *testing.T) {
	const principal = "windows:S-1-5-21-100-200-300-1001"
	revision := strings.Repeat("a", 64)
	row := func(device, subject string) DeviceUserBinding {
		return DeviceUserBinding{DeviceID: device, OSPrincipal: principal, Subject: subject, Revision: revision}
	}
	for _, tc := range []struct {
		name, device, want string
		rows               []DeviceUserBinding
	}{
		{"typed in lower case", "PC-1", "alice", []DeviceUserBinding{row("pc-1", "alice")}},
		{"another device", "PC-2", "", []DeviceUserBinding{row("pc-1", "alice")}},
		{"both spellings, one person", "PC-1", "alice", []DeviceUserBinding{row("pc-1", "alice"), row("PC-1", "alice")}},
		{"both spellings, two people", "PC-1", "", []DeviceUserBinding{row("pc-1", "alice"), row("PC-1", "bob")}},
	} {
		got, ok := Connection{DeviceUserBindings: tc.rows}.AssignedSubject(tc.device, principal)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q %v", tc.name, got, ok)
		}
	}
}
