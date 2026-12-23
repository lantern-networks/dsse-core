package model

import "strings"

// DeviceNameKey is the form of a device's name under which it is enrolled (enrolledinventory.NormalizeIdentity):
// trimmed and lower-cased. A certificate carries the name as the device wrote it, while the enrolled list, the
// Console and what is authored there use this form. Both name one device exactly when their keys are equal.
// strings.EqualFold is not that relation: it also equates distinct Unicode letters.
func DeviceNameKey(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// SameDevice reports whether two names are one enrolled device. Two empty names are not a device.
func SameDevice(a, b string) bool {
	key := DeviceNameKey(a)
	return key != "" && key == DeviceNameKey(b)
}
