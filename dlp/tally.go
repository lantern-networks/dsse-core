package dlp

import (
	"bytes"
	"hash/maphash"
)

// tallyRemembered is how many different values one tally tells apart, over all identifiers. Past it every
// occurrence counts, so a repeated value can raise a count but never lower it.
const tallyRemembered = 1 << 14

// tally counts the different values found for each identifier. The same card number written ten times is one card
// number: an AI chat sends the whole conversation again with every question, and what matters about a list is how
// many people are on it. It remembers keyed hashes, never the values.
type tally struct {
	counts map[IdentifierType]int
	seen   map[uint64]struct{}
	seed   maphash.Seed
}

func newTally() *tally {
	return &tally{counts: map[IdentifierType]int{}, seen: map[uint64]struct{}{}, seed: maphash.MakeSeed()}
}

// add counts one matched value as it was written.
func (t *tally) add(typ IdentifierType, value []byte) {
	t.addKey(typ, tallyKey(typ, value))
}

// has reports whether a value is remembered as counted.
func (t *tally) has(typ IdentifierType, value []byte) bool {
	_, ok := t.seen[t.hash(typ, tallyKey(typ, value))]
	return ok
}

// tallyKey returns a value in one spelling.
func tallyKey(typ IdentifierType, value []byte) []byte {
	switch typ {
	case MyNumber, CorporateNumber, CreditCard, Phone:
		digits := make([]byte, 0, 19)
		for _, b := range value {
			if asciiDigit(b) {
				digits = append(digits, b)
			}
		}
		value = digits
	case Email:
		value = bytes.ToLower(value)
	}
	return value
}

func (t *tally) hash(typ IdentifierType, key []byte) uint64 {
	var h maphash.Hash
	h.SetSeed(t.seed)
	_, _ = h.WriteString(string(typ))
	_ = h.WriteByte(0)
	_, _ = h.Write(key)
	return h.Sum64()
}

// addKey counts a value by what identifies it: the value in one spelling, or its digest.
func (t *tally) addKey(typ IdentifierType, key []byte) {
	sum := t.hash(typ, key)
	if _, again := t.seen[sum]; again {
		return
	}
	if len(t.seen) < tallyRemembered {
		t.seen[sum] = struct{}{}
	}
	t.counts[typ]++
}
