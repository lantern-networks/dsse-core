// Package hostpattern matches host names that a service numbers, such as push.clients6.google.com.
package hostpattern

import "strings"

// numbered holds the only patterns in which a "*" inside a name stands for a number. They belong to the built-in AI
// services. Anywhere else such a pattern has never matched a host, and giving one that is left in a saved or static
// setting a meaning would change what a deployment inspects.
var numbered = map[string]bool{
	"geminiweb-pa.clients*.google.com":                   true,
	"push.clients*.google.com":                           true,
	"alkalimakersuite-pa.clients*.google.com":            true,
	"webchannel-alkalimakersuite-pa.clients*.google.com": true,
	"alkalimakersuiteapplets.pa.clients*.google.com":     true,
}

// Numbered reports whether pattern is a built-in one with a "*" that stands for a number.
func Numbered(pattern string) bool {
	return numbered[pattern]
}

// WithoutNumbered returns patterns without the numbered ones, for lists that an operator wrote: there a "*" inside a
// name means nothing, also when it is written as a built-in pattern is.
func WithoutNumbered(patterns []string) []string {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if !Numbered(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), ".")) {
			out = append(out, p)
		}
	}
	return out
}

// MatchNumbered reports whether host is pattern with a number, of one digit or more, in place of each "*".
// Nothing but digits is accepted there, so a name that only resembles the pattern does not match it. Both values
// must already be lower-cased.
func MatchNumbered(host, pattern string) bool {
	if !Numbered(pattern) {
		return false
	}
	h := 0
	for p := 0; p < len(pattern); p++ {
		if pattern[p] != '*' {
			if h >= len(host) || host[h] != pattern[p] {
				return false
			}
			h++
			continue
		}
		start := h
		for h < len(host) && host[h] >= '0' && host[h] <= '9' {
			h++
		}
		if h == start {
			return false
		}
	}
	return h == len(host)
}
