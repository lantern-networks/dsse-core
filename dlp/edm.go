package dlp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Exact-Data-Match (EDM, slice E). An operator fingerprints a SENSITIVE dataset — a column of customer record
// ids, employee numbers, account keys — and the scan raises a finding (under the dataset's own identifier name)
// whenever one of those exact values appears in egress. It reuses the allowlist's salted-hash primitive but
// INCLUDES (detects) instead of suppressing, and — unlike the allowlist or a keyword classifier — it stores ONLY
// salted hashes rather than plaintext. Protect both hashes and salts: low-entropy
// source values can still be guessed from a dictionary.
//
// Scope (MVP): SINGLE-TOKEN values (ids, account numbers, emails — no internal spaces), matched exactly after a
// light normalization (lowercase, drop '-'/'_'). Multi-token / proximity / cell-based matching is the follow-on.

const (
	// edmMinTokenLen ignores trivial short tokens so a large body does not fingerprint every 1–3 char word.
	edmMinTokenLen = 5
	// edmMaxTokenLen bounds a token so a pathological run is not hashed whole.
	edmMaxTokenLen = 128
)

// Fingerprint is one operator dataset's exact-match set: salted hashes of its values, emitting the dataset's
// identifier name on a match. The zero value / nil is an empty set.
type Fingerprint struct {
	name   IdentifierType
	salt   string
	hashes map[string]bool
}

// ValidateFingerprintValues rejects definitions the scanner cannot tokenize.
// Short values retain the legacy ignore behavior; callers must also refuse an
// empty resulting dataset. Errors identify positions, never submitted values.
func ValidateFingerprintValues(values []string) error {
	for i, value := range values {
		value = strings.TrimSpace(value)
		if len(edmNormalize(value)) < edmMinTokenLen {
			continue
		}
		if len(value) > edmMaxTokenLen {
			return fmt.Errorf("value %d exceeds the 128-byte token limit", i+1)
		}
		for j := 0; j < len(value); j++ {
			if !edmTokenByte(value[j]) {
				return fmt.Errorf("value %d must be a single ASCII token using letters, digits, or - _ . @ +", i+1)
			}
		}
	}
	return nil
}

// NewFingerprint fingerprints raw dataset values (transit only) under name+salt. The values are normalized +
// hashed immediately and NOT retained (only the hashes are).
func NewFingerprint(name, salt string, values []string) *Fingerprint {
	f := &Fingerprint{name: IdentifierType(name), salt: salt, hashes: map[string]bool{}}
	for _, v := range values {
		if n := edmNormalize(v); len(n) >= edmMinTokenLen {
			f.hashes[f.hash(n)] = true
		}
	}
	return f
}

// NewFingerprintFromHashes rehydrates a fingerprint from already-computed salted hashes (durable storage) — the
// salt must match the one the hashes were computed with so scan-time token hashing lines up.
func NewFingerprintFromHashes(name, salt string, hashes []string) *Fingerprint {
	f := &Fingerprint{name: IdentifierType(name), salt: salt, hashes: make(map[string]bool, len(hashes))}
	for _, h := range hashes {
		if h = strings.TrimSpace(h); h != "" {
			f.hashes[h] = true
		}
	}
	return f
}

// Name returns the identifier the fingerprint emits.
func (f *Fingerprint) Name() string { return string(f.name) }

// Count returns how many distinct values are fingerprinted.
func (f *Fingerprint) Count() int {
	if f == nil {
		return 0
	}
	return len(f.hashes)
}

// Empty reports whether the fingerprint matches nothing.
func (f *Fingerprint) Empty() bool { return f == nil || len(f.hashes) == 0 }

// Hashes returns the salted hashes (sorted) for durable, non-secret storage.
func (f *Fingerprint) Hashes() []string {
	if f == nil {
		return nil
	}
	out := make([]string, 0, len(f.hashes))
	for h := range f.hashes {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func (f *Fingerprint) hash(normalized string) string {
	sum := sha256.Sum256([]byte(f.salt + "\x00" + string(f.name) + "\x00" + normalized))
	return hex.EncodeToString(sum[:])
}

// FingerprintSet is a tenant's collection of named EDM datasets, scanned together.
type FingerprintSet struct {
	fps []*Fingerprint
}

// NewFingerprintSet builds a set from compiled fingerprints (nil/empty entries dropped).
func NewFingerprintSet(fps []*Fingerprint) *FingerprintSet {
	set := &FingerprintSet{}
	for _, f := range fps {
		if !f.Empty() {
			set.fps = append(set.fps, f)
		}
	}
	return set
}

// Empty reports whether the set detects nothing.
func (s *FingerprintSet) Empty() bool { return s == nil || len(s.fps) == 0 }

// Names returns the dataset identifier names in the set (sorted).
func (s *FingerprintSet) Names() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.fps))
	for _, f := range s.fps {
		out = append(out, string(f.name))
	}
	sort.Strings(out)
	return out
}

// Subset returns a new set containing only the datasets whose name is in names — so a rule's scan runs only the
// EDM datasets that rule selected (policy-scoped detection). nil/empty names → empty set.
func (s *FingerprintSet) Subset(names []string) *FingerprintSet {
	if s == nil || len(names) == 0 {
		return &FingerprintSet{}
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	out := &FingerprintSet{}
	for _, f := range s.fps {
		if want[string(f.name)] {
			out.fps = append(out.fps, f)
		}
	}
	return out
}

// scan tokenizes data and, for each candidate token that hashes to a fingerprint, appends a match under that
// dataset's identifier name. One linear tokenize pass; each token is hashed once per dataset.
func (s *FingerprintSet) scan(data []byte, out *[]match) {
	if s.Empty() {
		return
	}
	n := len(data)
	for i := 0; i < n; {
		if !edmTokenByte(data[i]) {
			i++
			continue
		}
		j := i
		for j < n && edmTokenByte(data[j]) {
			j++
		}
		s.matchToken(data, i, j, out)
		// ★ A VALUE AT THE END OF A SENTENCE (2026-12-11, found reviewing the Sensitive Data help). '.', '@' and
		// '+' belong inside a token (an email, a dotted id), so "is CUST-100482." read as the token
		// "CUST-100482." and matched nothing: a full stop, typed or added on purpose, hid any listed value. The
		// token is asked for again without the email punctuation at its edges; the full token is still asked
		// first, so nothing that matched before stops matching.
		ti, tj := i, j
		for tj > ti && edmEdgeByte(data[tj-1]) {
			tj--
		}
		for ti < tj && edmEdgeByte(data[ti]) {
			ti++
		}
		if ti != i || tj != j {
			s.matchToken(data, ti, tj, out)
		}
		i = j
	}
}

// matchToken hashes one candidate token and appends a match for every dataset that holds it.
func (s *FingerprintSet) matchToken(data []byte, i, j int, out *[]match) {
	if tokLen := j - i; tokLen < edmMinTokenLen || tokLen > edmMaxTokenLen {
		return
	}
	norm := edmNormalize(string(data[i:j]))
	if len(norm) < edmMinTokenLen {
		return
	}
	for _, f := range s.fps {
		if f.hashes[f.hash(norm)] {
			*out = append(*out, match{f.name, i, j})
		}
	}
}

// edmEdgeByte is punctuation that belongs inside a token but, at its edge, is the sentence's, not the value's.
func edmEdgeByte(b byte) bool {
	return b == '.' || b == '@' || b == '+'
}

// edmTokenByte reports whether b can be part of an EDM token (id/account/email-like: alphanumerics + a few
// intra-token punctuation bytes). Spaces are NOT token bytes — MVP matches single tokens.
func edmTokenByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
		b == '-' || b == '_' || b == '.' || b == '@' || b == '+'
}

// edmNormalize canonicalizes a value/token for matching: lowercase and drop '-' and '_' (so "EMP-004217" and
// "emp004217" match). '.'/'@'/'+' are kept (email-significant).
func edmNormalize(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == '_' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}
