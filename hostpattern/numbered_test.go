package hostpattern

import "testing"

func TestAStarInsideANameStandsForANumber(t *testing.T) {
	const pattern = "push.clients*.google.com"
	for host, want := range map[string]bool{
		"push.clients6.google.com":             true,
		"push.clients12.google.com":            true,
		"push.clients.google.com":              false,
		"push.clientsx.google.com":             false,
		"push.clients6x.google.com":            false,
		"push.clients6.evil.google.com":        false,
		"push.clients6.google.com.example.com": false,
		"evil-push.clients6.google.com":        false,
		"push.clients6.google.co":              false,
		"":                                     false,
	} {
		if got := MatchNumbered(host, pattern); got != want {
			t.Errorf("%q: %v, want %v", host, got, want)
		}
	}
	// The last was never a pattern of the built-in list: one left in a setting still matches nothing.
	for _, other := range []string{"*", "*.google.com", "push.clients6.google.com", "push.clients*.example.com"} {
		if Numbered(other) || MatchNumbered("push.clients6.google.com", other) || MatchNumbered("push.clients6.example.com", other) {
			t.Errorf("%q is not a numbered pattern", other)
		}
	}
}
