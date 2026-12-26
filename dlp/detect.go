package dlp

import (
	"bytes"
	"io"
	"mime"
	"sort"
	"strings"
)

// Finding is a NON-SECRET result: an identifier type and how many different values of it were found. The engine
// never includes the matched bytes, an offset, or any surrounding context.
type Finding struct {
	Type  IdentifierType `json:"type"`
	Count int            `json:"count"`
	// AtLeast says that the upload was stopped before its end was read, so there may be more.
	AtLeast bool `json:"at_least,omitempty"`
}

const (
	// windowSize is the streaming carry-over/hold window. It is larger than every length-bounded identifier
	// and custom match, so boundary-straddling matches are retained. Email is inspected by a separate
	// incremental state machine; its unbounded dotted domain never expands this RAM window.
	windowSize = 4096
	// chunkSize is the streaming read granularity.
	chunkSize = 32 * 1024
)

// ShouldScan reports whether a body of the given Content-Type is worth scanning, and if not, a short reason
// for the dlp_scan_skipped audit. Only text-like types are scanned; binary/compressed content is skipped
// (the caller logs the reason). There is deliberately NO size ceiling — streaming inspects any size.
func ShouldScan(contentType string) (scan bool, reason string) {
	if contentType == "" {
		return true, ""
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}
	mt = strings.ToLower(mt)
	switch {
	// NOTE: multipart/* is deliberately NOT here — a multipart upload is routed to the buffered file path
	// (oss/fileextract), which parses the parts and extracts file contents; it is not raw-streamed as text.
	case strings.HasPrefix(mt, "text/"),
		mt == "application/json",
		strings.HasSuffix(mt, "+json"),
		mt == "application/x-www-form-urlencoded",
		mt == "application/xml",
		strings.HasSuffix(mt, "+xml"),
		mt == "application/csv",
		mt == "application/x-ndjson",
		mt == "application/graphql":
		return true, ""
	default:
		return false, "non_text_content_type"
	}
}

type match struct {
	typ        IdentifierType
	start, end int
}

// scan finds every identifier occurrence in data with its byte range. Numeric identifiers use a linear
// digit-run pass (fast); API keys use a prefix-gated regex. Matches are confirmed by a validator so false
// positives stay low.
func scan(data []byte) []match {
	out := scanNonEmail(data)
	// Email: gated on '@' so benign uploads never run the regex.
	if bytes.IndexByte(data, '@') >= 0 {
		for _, loc := range emailRE.FindAllIndex(data, -1) {
			out = append(out, match{Email, loc[0], loc[1]})
		}
	}
	return out
}

func scanNonEmail(data []byte) []match {
	var out []match
	scanDigitRuns(data, &out)
	scanSeparatedRuns(data, &out)
	if hasAPIKeyCandidate(data) {
		for _, loc := range apiKeyRE.FindAllIndex(data, -1) {
			out = append(out, match{APIKey, loc[0], loc[1]})
		}
	}
	// Japanese mobile phone: gated on the mobile-prefix literals.
	if hasCandidate(data, phoneJPLiterals) {
		for from := 0; ; {
			loc := phoneJPRE.FindIndex(data[from:])
			if loc == nil {
				break
			}
			start, end := from+loc[0], from+loc[1]
			// Eleven digits taken from a longer number are not a phone number. One may begin inside them all the
			// same, in the next column of a table.
			if (start > 0 && asciiDigit(data[start-1])) || (end < len(data) && asciiDigit(data[end])) {
				from = start + 1
				continue
			}
			out = append(out, match{Phone, start, end})
			from = end
		}
	}
	return out
}

// Options carries the optional per-scan configuration shared by every detector: operator-defined custom
// classifiers (slice C), exact-data-match fingerprint datasets (slice E), and an allowlist of known-safe values
// to suppress (slice F). The zero value is "built-in identifiers, suppress nothing".
type Options struct {
	Classifiers  *ClassifierSet
	Fingerprints *FingerprintSet
	Allowlist    *Allowlist
	// RetentionBudget is the process-scoped streaming Guard resource pool.
	// Nil uses the same protected process default; ordinary scanners ignore it.
	RetentionBudget *RetentionBudget
	// Hold is charged for what DetectBody unwraps. Nil charges nothing.
	Hold *Hold
}

// scanAll runs the built-in scan plus any operator-defined custom classifiers and EDM fingerprint datasets, then
// drops any match whose value is on the allowlist (known-safe). It is the single entry point every detector
// (Detect / Scanner / GuardReader) uses so custom identifiers, EDM, and allowlisting are honored uniformly on the
// buffered path. The streaming paths scan custom classifiers independently to preserve each matcher's
// non-overlapping phase while avoiding cross-classifier retention chains.
func scanAll(data []byte, opts Options) []match {
	out := scan(data)
	opts.Classifiers.scan(data, &out)
	opts.Fingerprints.scan(data, &out)
	return suppressAllowlisted(data, out, opts.Allowlist)
}

// The streaming paths commit custom classifiers independently so overlapping
// matchers cannot chain their shared release frontier backwards forever.
func scanBaseAll(data []byte, opts Options) []match {
	out := scanNonEmail(data)
	opts.Fingerprints.scan(data, &out)
	return suppressAllowlisted(data, out, opts.Allowlist)
}

func suppressAllowlisted(data []byte, out []match, allowlist *Allowlist) []match {
	if !allowlist.Empty() {
		kept := out[:0]
		for _, m := range out {
			if allowlist.Allowed(m.typ, data[m.start:m.end]) {
				continue // known-safe value (e.g. a test card) — suppress the finding
			}
			kept = append(kept, m)
		}
		out = kept
	}
	return out
}

// hasAPIKeyCandidate reports whether data contains any API-key prefix literal (fast memchr-based gate).
func hasAPIKeyCandidate(data []byte) bool { return hasCandidate(data, apiKeyLiterals) }

// hasCandidate reports whether data contains any of the given literal prefixes (fast memchr-based gate) — the
// cheap pre-check that keeps an expensive regex off the critical path for bodies that can't match.
func hasCandidate(data []byte, literals [][]byte) bool {
	for _, lit := range literals {
		if bytes.Contains(data, lit) {
			return true
		}
	}
	return false
}

// scanDigitRuns finds each maximal run of ASCII digits that is delimited by non-word boundaries (matching
// \b\d{n}\b) and, by length, validates it as a My Number (12, mod-11), Corporate Number (13, mod-9), and/or
// credit card (13–19, issuer range and Luhn). One linear pass; no regex.
func scanDigitRuns(data []byte, out *[]match) {
	n := len(data)
	for i := 0; i < n; {
		if data[i] < '0' || data[i] > '9' {
			i++
			continue
		}
		j := i
		for j < n && data[j] >= '0' && data[j] <= '9' {
			j++
		}
		// Word-boundary check: the run must not be adjacent to a letter/underscore (a digit run inside an
		// alphanumeric token is not a delimited identifier).
		leftOK := i == 0 || !isWordByte(data[i-1])
		rightOK := j == n || !isWordByte(data[j])
		if leftOK && rightOK && !decimalFraction(data, i, j) {
			run := data[i:j]
			switch length := j - i; {
			case length == 12:
				if validMyNumber(run) {
					*out = append(*out, match{MyNumber, i, j})
				}
			case length == 13:
				if validCorporateNumber(run) {
					*out = append(*out, match{CorporateNumber, i, j})
				}
				if validCardNumber(run) {
					*out = append(*out, match{CreditCard, i, j})
				}
			case length >= 14 && length <= 19:
				if validCardNumber(run) {
					*out = append(*out, match{CreditCard, i, j})
				}
			}
		}
		i = j
	}
}

// scanSeparatedRuns detects numeric identifiers written in groups joined by a single space or hyphen
// ("4111 1111 1111 1111", "1234 5678 9018", "9-2345-6789-0123"), which is how they are almost always pasted into a
// prompt, a form or a document. scanDigitRuns only sees contiguous runs.
//
// The grouping must be one that people write for that number. Programs join numbers with hyphens too: a Windows
// user's identifier (S-1-5-21-…-…-…-1001) is in ordinary traffic, and any 14 to 19 of its digits taken without
// regard to the groups are now and then a valid card number.
func scanSeparatedRuns(data []byte, out *[]match) {
	n := len(data)
	var groups [][2]int // the digit groups of one token
	for i := 0; i < n; {
		if data[i] < '0' || data[i] > '9' || (i > 0 && isWordByte(data[i-1])) {
			i++
			continue
		}
		groups = groups[:0]
		j := i
		for {
			start := j
			for j < n && data[j] >= '0' && data[j] <= '9' {
				j++
			}
			groups = append(groups, [2]int{start, j})
			// A separator is consumed only when a digit follows it, so a trailing or double one ends the token.
			if j+1 < n && (data[j] == ' ' || data[j] == '-') && data[j+1] >= '0' && data[j+1] <= '9' {
				j++
				continue
			}
			break
		}
		i = j
		if j < n && isWordByte(data[j]) {
			groups = groups[:len(groups)-1]
		} else {
			scanGroupedJapaneseNumbers(data, groups, out)
		}
		scanGroupedCards(data, groups, out)
	}
}

// joinGroups returns the digits of the groups, or nil when there are more than an identifier has.
func joinGroups(data []byte, groups [][2]int, scratch *[19]byte) []byte {
	run := scratch[:0]
	for _, g := range groups {
		if len(run)+g[1]-g[0] > len(scratch) {
			return nil
		}
		run = append(run, data[g[0]:g[1]]...)
	}
	return run
}

// scanGroupedJapaneseNumbers classifies a whole token: a My Number in groups of three or more digits, a Corporate
// Number in groups of four or more after an optional leading check digit.
func scanGroupedJapaneseNumbers(data []byte, groups [][2]int, out *[]match) {
	if len(groups) < 2 || len(groups) > 4 {
		return
	}
	var scratch [19]byte
	run := joinGroups(data, groups, &scratch)
	start, end := groups[0][0], groups[len(groups)-1][1]
	shortest := func(groups [][2]int) int {
		least := len(scratch)
		for _, g := range groups {
			least = min(least, g[1]-g[0])
		}
		return least
	}
	switch {
	case len(run) == 12 && shortest(groups) >= 3 && validMyNumber(run):
		*out = append(*out, match{MyNumber, start, end})
	case len(run) == 13 && (shortest(groups) >= 4 || groups[0][1]-start == 1 && shortest(groups[1:]) >= 4) && validCorporateNumber(run):
		*out = append(*out, match{CorporateNumber, start, end})
	}
}

// cardGroupings are the ways a card number is written, longest first.
var cardGroupings = [][]int{{4, 4, 4, 4, 3}, {4, 4, 4, 4, 2}, {4, 4, 4, 4, 1}, {4, 4, 4, 4}, {4, 6, 6}, {4, 6, 5}, {4, 6, 4}, {6, 13}, {8, 8}}

// scanGroupedCards finds card numbers among a token's groups. Short numbers may stand beside the card (a list
// number, a date, a security code); a longer neighbour makes it part of something else.
func scanGroupedCards(data []byte, groups [][2]int, out *[]match) {
	size := func(k int) int { return groups[k][1] - groups[k][0] }
	var scratch [19]byte
	for i := 0; i < len(groups); {
		next := i + 1
		if i == 0 || size(i-1) <= 3 {
			for _, form := range cardGroupings {
				end := i + len(form)
				if end > len(groups) || end < len(groups) && size(end) > 3 {
					continue
				}
				fits := true
				for k, want := range form {
					fits = fits && size(i+k) == want
				}
				if fits && validCardNumber(joinGroups(data, groups[i:end], &scratch)) {
					*out = append(*out, match{CreditCard, groups[i][0], groups[end-1][1]})
					next = end
					break
				}
			}
		}
		i = next
	}
}

// findings converts a per-type count map into a stable, sorted slice.
func findings(counts map[IdentifierType]int) []Finding {
	if len(counts) == 0 {
		return nil
	}
	out := make([]Finding, 0, len(counts))
	for t, c := range counts {
		out = append(out, Finding{Type: t, Count: c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out
}

// Detect scans a fully-buffered body and returns non-secret findings (built-in identifiers only). It honors the
// Content-Type gate. Use it when the whole body is already in memory; use DetectStream for arbitrary-size
// streaming bodies, or DetectWith to include operator-defined custom classifiers.
func Detect(data []byte, contentType string) []Finding { return DetectWith(data, contentType, nil) }

// DetectWith is Detect plus the given operator-defined custom classifiers (nil set = built-ins only).
func DetectWith(data []byte, contentType string, set *ClassifierSet) []Finding {
	return DetectWithOptions(data, contentType, Options{Classifiers: set})
}

// DetectWithOptions is Detect plus custom classifiers and/or an allowlist (Options).
func DetectWithOptions(data []byte, contentType string, opts Options) []Finding {
	if ok, _ := ShouldScan(contentType); !ok {
		return nil
	}
	t := newTally()
	for _, m := range scanAll(data, opts) {
		t.add(m.typ, data[m.start:m.end])
	}
	return findings(t.counts)
}

// Scanner is a streaming, Writer-driven detector for a single body. Feed it bytes with Write (e.g. via
// io.TeeReader so it observes an upload without altering it), then call Findings once at the end. It keeps a
// windowSize-byte carry-over tail so an identifier straddling a Write boundary is never missed and never
// double-counted: a match is counted once, when it lies entirely before the retained tail (its bytes are then
// dropped), and the residual tail is counted by Findings. Email uses incremental matching and a complete-value
// hash for exact allowlist matching, without retaining the unbounded match. Not safe for concurrent use.
type Scanner struct {
	tally  *tally
	buf    []byte
	origin int64
	custom *customStreamState
	email  *emailStream
	done   bool
	opts   Options
}

// NewScanner returns a ready streaming Scanner (built-in identifiers only).
func NewScanner() *Scanner { return NewScannerWithOptions(Options{}) }

// NewScannerWith returns a streaming Scanner that also detects the given operator-defined custom classifiers.
func NewScannerWith(set *ClassifierSet) *Scanner {
	return NewScannerWithOptions(Options{Classifiers: set})
}

// NewScannerWithOptions returns a streaming Scanner honoring custom classifiers and/or an allowlist.
func NewScannerWithOptions(opts Options) *Scanner {
	return &Scanner{tally: newTally(), buf: make([]byte, 0, chunkSize+windowSize),
		custom: newCustomStreamState(opts.Classifiers), email: newEmailStream(opts.Allowlist), opts: opts}
}

// windowCommit returns how far buf may be safely released/dropped in a streaming scan. The base boundary is
// windowSize bytes behind the end (so no future read can extend a match into the released prefix), lowered so
// it never cuts a currently-detected match that straddles it (which would drop part of the match and miss it
// after compaction). final=true releases everything (EOF). Matches ending at or before the returned dropTo
// are entirely within the released prefix and can be committed exactly once.
func windowCommit(buf []byte, matches []match, final bool) int {
	if final {
		return len(buf)
	}
	dropTo := len(buf) - windowSize
	if dropTo <= 0 {
		return 0
	}
	for changed := true; changed; {
		changed = false
		for _, m := range matches {
			if m.start < dropTo && m.end > dropTo {
				dropTo = m.start
				changed = true
			}
		}
	}
	if dropTo < 0 {
		return 0
	}
	return dropTo
}

// Write feeds bytes to the scanner. It never errors and always consumes all of p, so it is safe as an
// io.TeeReader sink on the critical forwarding path (it must not stall or fail the upload).
func (s *Scanner) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		step := len(p)
		if step > chunkSize {
			step = chunkSize
		}
		s.buf = append(s.buf, p[:step]...)
		for _, m := range s.email.write(p[:step]) {
			if !m.allowed {
				s.tally.addKey(Email, m.digest[:])
			}
		}
		s.advance(false)
		p = p[step:]
	}
	return n, nil
}

func (s *Scanner) advance(final bool) {
	matches := scanBaseAll(s.buf, s.opts)
	dropTo := windowCommit(s.buf, matches, final)
	for _, m := range matches {
		if m.end <= dropTo {
			s.tally.add(m.typ, s.buf[m.start:m.end])
		}
	}
	for _, m := range s.custom.stable(s.buf, s.origin, dropTo, s.opts.Allowlist) {
		s.custom.commit(m)
		if !m.allowed {
			s.tally.add(m.typ, s.buf[m.start:m.end])
		}
	}
	if dropTo > 0 && !final {
		s.buf = append(s.buf[:0], s.buf[dropTo:]...)
		s.origin += int64(dropTo)
	}
}

// Findings finalizes the scan (counting the residual tail) and returns non-secret findings. Idempotent: the
// residual is counted only once even if called multiple times.
func (s *Scanner) Findings() []Finding {
	if !s.done {
		for _, m := range s.email.finish() {
			if !m.allowed {
				s.tally.addKey(Email, m.digest[:])
			}
		}
		s.advance(true)
		s.done = true
	}
	return findings(s.tally.counts)
}

// DetectStream scans a body of any size and returns non-secret findings. Its email detector retains only a
// bounded local-part suffix and digest state even for an unfinished long address. The caller is
// responsible for the Content-Type gate (ShouldScan) and for logging dlp_scan_skipped when it returns false;
// DetectStream itself scans whatever bytes it is given.
func DetectStream(r io.Reader) ([]Finding, error) { return DetectStreamWithOptions(r, Options{}) }

// DetectStreamWith is DetectStream plus the given operator-defined custom classifiers (nil set = built-ins only).
func DetectStreamWith(r io.Reader, set *ClassifierSet) ([]Finding, error) {
	return DetectStreamWithOptions(r, Options{Classifiers: set})
}

// DetectStreamWithOptions is DetectStream honoring custom classifiers and/or an allowlist (Options).
func DetectStreamWithOptions(r io.Reader, opts Options) ([]Finding, error) {
	s := NewScannerWithOptions(opts)
	if _, err := io.Copy(s, r); err != nil {
		return s.Findings(), err
	}
	return s.Findings(), nil
}
