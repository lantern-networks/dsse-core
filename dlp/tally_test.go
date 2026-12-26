package dlp

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// A list of people counts as many as are on it; one person's number does not, however often it is written.
func TestTheSameValueCountsOnce(t *testing.T) {
	customer, errs := NewClassifierSet([]ClassifierSpec{{Name: "customer", Kind: ClassifierRegex, Pattern: "SMP-[0-9]{6}"}})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	var list strings.Builder
	for i := range 300 {
		fmt.Fprintf(&list, "SMP-%06d,090-%04d-1234,person%d@example.test\n", 200000+i, i, i)
	}
	conversation := strings.Repeat("SMP-200000 4242 4242 4242 4242 4242424242424242 4242-4242-4242-4242 Person@Example.test person@example.test 090-1234-5678 09012345678\n", 20)
	for _, tc := range []struct {
		name, body string
		want       map[IdentifierType]int
	}{
		{"a list", list.String(), map[IdentifierType]int{"customer": 300, Phone: 300, Email: 300}},
		{"one person, many times", conversation, map[IdentifierType]int{"customer": 1, CreditCard: 1, Email: 1, Phone: 1}},
		{"a phone number inside a longer number", "4909012345678901 x", nil},
		{"inside a long run of digits", strings.Repeat("090", 200) + " x", nil},
		{"beside a number in another column", "1234091\t09012345678\n1234090\t08087654321\n12340901\t070-1111-2222\n", map[IdentifierType]int{Phone: 3}},
	} {
		opts := Options{Classifiers: customer}
		body := DetectBody([]byte(tc.body), "text/plain", opts).Findings
		stream, err := DetectStreamWithOptions(inPieces(tc.body), opts)
		if err != nil {
			t.Fatal(err)
		}
		guard := NewGuardReaderWithOptions(strings.NewReader(tc.body), nil, opts)
		if _, err := io.Copy(io.Discard, guard); err != nil {
			t.Fatal(err)
		}
		for path, got := range map[string][]Finding{"whole": body, "stream": stream, "guard": guard.Findings()} {
			if len(got) != len(tc.want) {
				t.Errorf("%s, %s: found %v, want %v", tc.name, path, got, tc.want)
			}
			for _, f := range got {
				if f.Count != tc.want[f.Type] || f.AtLeast {
					t.Errorf("%s, %s: found %+v, want %v", tc.name, path, f, tc.want)
				}
			}
		}
	}
}

// inPieces hands a body over in small pieces, so that values straddle them.
func inPieces(s string) io.Reader { return &smallReads{strings.NewReader(s)} }

type smallReads struct{ r io.Reader }

func (s *smallReads) Read(p []byte) (int, error) { return s.r.Read(p[:min(len(p), 7)]) }

func TestAStoppedStreamReportsAtLeast(t *testing.T) {
	var list strings.Builder
	for i := range 50 {
		fmt.Fprintf(&list, "person%d@example.test\n", i)
	}
	g := NewGuardReader(strings.NewReader(list.String()), map[IdentifierType]int{Email: 10})
	if _, err := io.Copy(io.Discard, g); !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
	if got := g.Findings(); len(got) != 1 || got[0].Count != 10 || !got[0].AtLeast {
		t.Fatalf("found %+v, want at least 10", got)
	}
	one := NewGuardReader(strings.NewReader(strings.Repeat("person@example.test\n", 50)), map[IdentifierType]int{Email: 10})
	if _, err := io.Copy(io.Discard, one); err != nil {
		t.Fatalf("one address written fifty times was stopped: %v", err)
	}
}

// Past what a tally remembers a count may be too high, never too low.
func TestATallyNeverCountsTooFew(t *testing.T) {
	c := newTally()
	for i := range tallyRemembered + 500 {
		c.add(Email, fmt.Appendf(nil, "p%d@example.test", i))
	}
	if c.counts[Email] != tallyRemembered+500 {
		t.Fatalf("counted %d, want %d", c.counts[Email], tallyRemembered+500)
	}
}
