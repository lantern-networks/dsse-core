package grantstore

import "testing"

// Requiring a new sign-in is for the host and port, and for a website also for the other way its connection may have
// been recorded: its address, or its name.
func TestWhatRequiringANewSignInCovers(t *testing.T) {
	for _, tc := range []struct {
		fence, scope string
		want         bool
	}{
		{"app.example:8080", "http://app.example:8080", true},
		{"http://app.example:8080", "https://app.example:8080", true},
		{"127.0.0.1:8080", "http://app.example:8080", true},
		{"http://127.0.0.1:8080", "http://app.example:8080", true},
		{"https://app.example:443", "https://203.0.113.7:443", true},
		{"http://[2001:db8::7]:80", "http://app.example:80", true},
		{"", "https://app.example:443", true},
		{"app.example:443", "", true},
		{"https://app.example:443", "https://other.example:443", false},
		{"203.0.113.7:443", "https://203.0.113.8:443", false},
		{"203.0.113.7:8443", "https://app.example:443", false},
		{"10.0.0.5:22", "db.example:22", false},
		{"10.0.0.5:22", "10.0.0.6:22", false},
		{"unreadable", "https://app.example:443", false},
	} {
		if got := ReauthenticationCovers(tc.fence, tc.scope); got != tc.want {
			t.Errorf("%q for %q: %v", tc.fence, tc.scope, got)
		}
	}
}
