package decision

import "testing"

// A rule for a service whose host has a number in it decides the same host under another number.
func TestARuleForANumberedHostMatchesAnyNumber(t *testing.T) {
	expected := map[string]any{"op": "in", "values": []any{"gemini.google.com", "push.clients*.google.com"}}
	for host, want := range map[string]bool{
		"push.clients6.google.com":             true,
		"PUSH.clients10.google.com":            true,
		"push.clients.google.com":              false,
		"push.clients6.google.com.example.com": false,
	} {
		if got := hostnameConditionMatches([]string{host}, expected); got != want {
			t.Errorf("%q: %v, want %v", host, got, want)
		}
	}
}
