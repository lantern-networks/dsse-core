package dlp

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/lantern-networks/dsse-core/fileextract"
)

// Services do not send what a person typed as it was typed. A newline becomes \n in JSON, a Japanese character may
// become \u30c9, a space becomes + or %20 in a form, and some AI services send the text as protobuf, or as protobuf
// in base64 in a form field. A spreadsheet may be sent under a type that does not say so, or inside a message. An identifier inside any of these does not look like one: the character before it is
// part of an escape, or its bytes are not there at all.
//
// DetectBody therefore looks at a body twice: as it was sent, and as the text it carries once these are undone. An
// occurrence seen both ways is one occurrence, so each identifier counts the larger number and never the sum.
//
// It needs the whole body. A body inspected as a stream (Scanner, GuardReader) is looked at only as it was sent.

const (
	unwrapMaxDepth   = 6
	unwrapMaxOutput  = 32 << 20
	unwrapMinBase64  = 16
	protobufMaxDepth = 32
	unwrapTogether   = 64 << 10
)

// Inspection is what DetectBody can say about a body.
type Inspection struct {
	Findings []Finding
	Readable bool // something in the body can be read as text
	// Incomplete says that the body carries more than was looked at: it is packed deeper, or unpacks to more, than
	// the limits allow, or a packed part is broken. What was found until then is in Findings.
	Incomplete bool
	// ResourceLimited says that Options.Hold had no room for what the body unpacks to. It is Incomplete too.
	ResourceLimited bool
}

// DetectBody inspects a whole body.
func DetectBody(data []byte, contentType string, opts Options) Inspection {
	var r Inspection
	counts := map[IdentifierType]int{}
	scan := func(t *tally, view []byte) {
		for _, m := range scanAll(view, opts) {
			t.add(m.typ, view[m.start:m.end])
		}
	}
	keepLarger := func(t *tally) {
		for typ, n := range t.counts {
			if n > counts[typ] {
				counts[typ] = n
			}
		}
	}
	// unwrap looks at what one reading of the body gives, and reports whether another reading can differ.
	var undone []*tally // what the body holds once its escapes are undone, for each reading
	unwrap := func(messageFirst bool, read func(*unwrapper) bool) bool {
		t := newTally()
		u := &unwrapper{messageFirst: messageFirst, framesAt: framesAt(contentType), hold: opts.Hold, look: func(b []byte) { scan(t, b) }}
		if read(u) {
			r.Readable = true
			u.flush()
			keepLarger(t)
			undone = append(undone, t)
		}
		r.Incomplete = r.Incomplete || u.incomplete
		r.ResourceLimited = r.ResourceLimited || u.limited
		opts.Hold.Shrink(u.charged)
		return u.sawMessage
	}
	declared, _ := ShouldScan(contentType)
	if declared || sniffsAsText(data) {
		r.Readable = true
		text := func(u *unwrapper) bool { u.text(data, isFormContentType(contentType), 0); return true }
		if unwrap(false, text) {
			unwrap(true, text)
		}
		// As it was sent. A value that begins with the letter of an escape (\nperson@example.test) and was seen above
		// without it would be another one here. One that was not is as it was written: C:\ref-123456.
		t := newTally()
		for _, m := range scanAll(data, opts) {
			if r.Incomplete || !seenWithoutEscape(undone, m.typ, data, m.start, m.end) {
				t.add(m.typ, data[m.start:m.end])
			}
		}
		keepLarger(t)
	}
	// A type that names no text may be a message whose bytes all happen to be printable, and a type that names
	// text may be framed or packed (application/connect+json).
	if !declared || !plainText(data) || fileextract.IsDocument(data) {
		message := func(u *unwrapper) bool { return u.binary(data, 0) }
		if unwrap(false, message) {
			unwrap(true, message)
		}
	}
	r.Findings = findings(counts)
	if r.Incomplete {
		for i := range r.Findings {
			r.Findings[i].AtLeast = true
		}
	}
	return r
}

// seenWithoutEscape reports whether the value at data[start:end] begins with the letter of an escape, and the same
// value without that escape is in one of the tallies.
func seenWithoutEscape(tallies []*tally, typ IdentifierType, data []byte, start, end int) bool {
	if start == 0 || data[start-1] != '\\' || bytes.IndexByte([]byte("nrtbfu"), data[start]) < 0 {
		return false
	}
	value := unescapeJSON(data[start-1 : end])
	_, first := utf8.DecodeRune(value)
	if first == len(value) {
		return false
	}
	for _, t := range tallies {
		if t.has(typ, value[first:]) {
			return true
		}
	}
	return false
}

// framesAt returns how deep a body of this type holds gRPC or Connect frames: at the top, or inside the base64 of
// grpc-web-text. It returns -1 for a type that does not say so.
func framesAt(contentType string) int {
	t := strings.ToLower(contentType)
	switch {
	case strings.HasPrefix(t, "application/grpc-web-text"):
		return 1
	case strings.HasPrefix(t, "application/grpc"), strings.HasPrefix(t, "application/connect+"):
		return 0
	}
	return -1
}

func sniffsAsText(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	ok, _ := ShouldScan(http.DetectContentType(data[:min(len(data), 512)]))
	return ok
}

func isFormContentType(contentType string) bool {
	const form = "application/x-www-form-urlencoded"
	return len(contentType) >= len(form) && bytes.EqualFold([]byte(contentType[:len(form)]), []byte(form))
}

// unwrapper hands on the text a body carries, in pieces that stand apart.
//
// A protobuf field does not say whether it holds text or another message, and a few values can be read as either.
// messageFirst chooses the reading; sawMessage says that the choice can matter.
type unwrapper struct {
	messageFirst bool
	sawMessage   bool
	framesAt     int
	unpacked     int  // bytes decompressed so far
	incomplete   bool // see Inspection
	limited      bool
	hold         *Hold
	charged      int // what this unwrapper has reserved and not given back
	emitted      int
	look         func([]byte)
	small        bytes.Buffer // pieces gathered to be looked at together, one per line
}

// charge reserves n bytes before they are allocated. Without room the unwrapping stops where it is.
func (u *unwrapper) charge(n int) bool {
	if u.limited || u.hold.Grow(n) != nil {
		u.limited, u.incomplete = true, true
		return false
	}
	u.charged += n
	return true
}

func (u *unwrapper) giveBack(n int) {
	u.hold.Shrink(n)
	u.charged -= n
}

func (u *unwrapper) emit(s []byte) {
	if room := unwrapMaxOutput - u.emitted; len(s) > room {
		s = s[:room]
		u.incomplete = true
	}
	u.emitted += len(s)
	if u.small.Len()+len(s) >= unwrapTogether {
		u.flush()
	}
	if len(s) >= unwrapTogether {
		u.look(s)
		return
	}
	u.small.Write(s)
	u.small.WriteByte('\n')
}

func (u *unwrapper) flush() {
	if u.small.Len() > 0 {
		u.look(u.small.Bytes())
		u.small.Reset()
	}
}

func (u *unwrapper) text(s []byte, form bool, depth int) {
	if form {
		if !u.charge(len(s)) {
			return
		}
		defer u.giveBack(len(s))
		s = unescapeForm(s)
	}
	if bytes.IndexByte(s, '\\') >= 0 {
		if !u.charge(len(s)) {
			return
		}
		defer u.giveBack(len(s))
		s = unescapeJSON(s)
	}
	u.emit(s)
	for i := 0; i < len(s); {
		if !isBase64Byte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isBase64Byte(s[j]) {
			j++
		}
		if j-i >= unwrapMinBase64 || depth < unwrapMaxDepth && base64Value(s, i, j) {
			if !u.charge(j - i) {
				return
			}
			if b := decodeBase64(s[i:j]); depth < unwrapMaxDepth {
				u.either(b, depth+1)
			} else if _, message := parseProtobuf(b); message || plainText(b) || fileextract.IsDocument(b) {
				u.incomplete = true
			}
			u.giveBack(j - i)
		}
		i = j
	}
}

// base64Value reports whether s[i:j] and its padding are all of a value in JSON, a form, a data URL or a field. In a
// place like that a few characters are worth decoding: a customer number alone comes to fewer than an ordinary
// word may have.
func base64Value(s []byte, i, j int) bool {
	if j-i < 4 || i > 0 && bytes.IndexByte([]byte(`"=&,`), s[i-1]) < 0 {
		return false
	}
	for pad := 0; pad < 2 && j < len(s) && s[j] == '='; pad++ {
		j++
	}
	return j == len(s) || s[j] == '"' || s[j] == '&'
}

// either reads b as text or as a message, and reports whether it held text.
func (u *unwrapper) either(b []byte, depth int) bool {
	if !plainText(b) || fileextract.IsDocument(b) {
		return u.binary(b, depth)
	}
	if _, ok := parseProtobuf(b); ok {
		u.sawMessage = true
		if u.messageFirst && u.binary(b, depth) {
			return true
		}
	}
	u.text(b, false, depth)
	return true
}

// binary reads b as one protobuf message, or as the length-prefixed messages of gRPC, gRPC-Web and Connect. It
// reports whether they held text.
func (u *unwrapper) binary(b []byte, depth int) bool {
	if depth >= unwrapMaxDepth {
		_, message := parseProtobuf(b)
		u.incomplete = u.incomplete || message || fileextract.IsDocument(b)
		return false
	}
	if u.document(b, depth) {
		return true
	}
	if fields, ok := parseProtobuf(b); ok {
		u.sawMessage = true
		return u.message(fields, depth, 0)
	}
	messages, ok := u.splitFrames(b, depth == u.framesAt)
	if !ok {
		return false
	}
	read := false
	for _, m := range messages {
		read = u.either(m, depth+1) || read
	}
	return read
}

// document looks at the text of an Office document or a PDF, and reports whether b is one. One that cannot be read to
// its end leaves the body incomplete.
func (u *unwrapper) document(b []byte, depth int) bool {
	if !fileextract.IsDocument(b) {
		return false
	}
	room := unwrapMaxOutput - u.unpacked
	if room <= 0 {
		u.incomplete = true
		return true
	}
	text, used, err := fileextract.ExtractDocument(b, room)
	u.unpacked += used
	u.incomplete = u.incomplete || err != nil
	if len(text) > 0 && u.charge(len(text)) {
		u.text([]byte(text), false, depth+1)
		u.giveBack(len(text))
	}
	return true
}

func (u *unwrapper) message(fields [][]byte, depth, nested int) bool {
	read := false
	for _, f := range fields {
		if u.document(f, depth) {
			read = true
			continue
		}
		isText := plainText(f)
		if (!isText || u.messageFirst) && nested < protobufMaxDepth {
			if inner, ok := parseProtobuf(f); ok && u.message(inner, depth, nested+1) {
				read = true
				continue
			}
		}
		if isText {
			u.text(f, false, depth+1)
			read = true
		} else if nested >= protobufMaxDepth {
			_, message := parseProtobuf(f)
			u.incomplete = u.incomplete || message
		}
	}
	return read
}

// parseProtobuf returns the length-delimited fields of b when all of b reads as one protobuf message.
func parseProtobuf(b []byte) ([][]byte, bool) {
	if len(b) == 0 {
		return nil, false
	}
	var fields [][]byte
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 || tag>>3 > 1<<29-1 {
			return nil, false
		}
		b = b[n:]
		skip := uint64(0)
		switch tag & 7 {
		case 0:
			if _, n = binary.Uvarint(b); n <= 0 {
				return nil, false
			}
			skip = uint64(n)
		case 1:
			skip = 8
		case 2:
			size, n := binary.Uvarint(b)
			if n <= 0 || size > uint64(len(b)-n) {
				return nil, false
			}
			b = b[n:]
			if size > 0 {
				fields = append(fields, b[:size])
			}
			skip = size
		case 5:
			skip = 4
		default:
			return nil, false
		}
		if skip > uint64(len(b)) {
			return nil, false
		}
		b = b[skip:]
	}
	return fields, true
}

// splitFrames splits a body made only of frames: one flag byte, a four-byte length, the message. A message
// marked compressed is returned decompressed when it is gzip.
//
// Nothing in a frame says that it is one. Unless the type of the body does (known), anything that does not fit
// means that these are not frames. When it does, the messages that can be read are returned and the rest is noted.
func (u *unwrapper) splitFrames(b []byte, known bool) ([][]byte, bool) {
	var messages [][]byte
	known = known && !plainText(b)
	for len(b) > 0 {
		if len(b) < 5 || b[0]&^0x83 != 0 || uint64(binary.BigEndian.Uint32(b[1:])) > uint64(len(b)-5) {
			if !known {
				return nil, false
			}
			u.incomplete = true
			break
		}
		size := uint64(binary.BigEndian.Uint32(b[1:]))
		m := b[5 : 5+size]
		if b[0]&1 != 0 && len(m) > 0 {
			r, err := gzip.NewReader(bytes.NewReader(m))
			if err != nil {
				if !known {
					return nil, false
				}
				u.incomplete = true
				b = b[5+size:]
				continue
			}
			// What does decompress is looked at even when the rest does not.
			room := unwrapMaxOutput - u.unpacked
			before := u.hold.Size()
			m, err = ReadHeld(r, room+1, u.hold)
			u.charged += u.hold.Size() - before
			u.limited = u.limited || errors.Is(err, ErrRetentionLimit)
			if err != nil || len(m) > room {
				u.incomplete = true
				m = m[:min(len(m), room)]
			}
			u.unpacked += len(m)
		}
		if len(m) > 0 {
			messages = append(messages, m)
		}
		b = b[5+size:]
	}
	return messages, len(messages) > 0
}

func plainText(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7f {
			return false
		}
	}
	return true
}

func isBase64Byte(c byte) bool {
	return isWordByte(c) || c == '+' || c == '/' || c == '-'
}

func decodeBase64(s []byte) []byte {
	enc := base64.RawStdEncoding
	if bytes.ContainsAny(s, "-_") {
		enc = base64.RawURLEncoding
	}
	out := make([]byte, enc.DecodedLen(len(s)))
	n, err := enc.Decode(out, s)
	if err != nil {
		return nil
	}
	return out[:n]
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func unescapeForm(s []byte) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			out = append(out, ' ')
		case s[i] == '%' && i+2 < len(s) && unhex(s[i+1]) >= 0 && unhex(s[i+2]) >= 0:
			out = append(out, byte(unhex(s[i+1])<<4|unhex(s[i+2])))
			i += 2
		default:
			out = append(out, s[i])
		}
	}
	return out
}

// unescapeJSON undoes string escapes wherever they stand. JSON inside a JSON string is escaped again, so any number
// of backslashes before the letter is taken as one.
func unescapeJSON(s []byte) []byte {
	if bytes.IndexByte(s, '\\') < 0 {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			out = append(out, s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && s[j] == '\\' {
			j++
		}
		if j == len(s) {
			break
		}
		switch s[j] {
		case 'n', 'r', 't', 'b', 'f':
			out = append(out, '\n')
			i = j + 1
		case 'u':
			r, n := unescapeUnicode(s[j:])
			if n == 0 {
				out = append(out, '\\')
				i = j
				continue
			}
			if utf16.IsSurrogate(r) {
				k := j + n
				for k < len(s) && s[k] == '\\' {
					k++
				}
				if low, m := unescapeUnicode(s[k:]); k > j+n && m > 0 && utf16.DecodeRune(r, low) != utf8.RuneError {
					r, n = utf16.DecodeRune(r, low), k+m-j
				}
			}
			out = utf8.AppendRune(out, r)
			i = j + n
		case '"', '/':
			out = append(out, s[j])
			i = j + 1
		default:
			out = append(out, '\\')
			i = j
		}
	}
	return out
}

// unescapeUnicode reads uXXXX at the start of s and returns its length, or 0.
func unescapeUnicode(s []byte) (rune, int) {
	if len(s) < 5 || s[0] != 'u' {
		return 0, 0
	}
	r := rune(0)
	for _, c := range s[1:5] {
		d := unhex(c)
		if d < 0 {
			return 0, 0
		}
		r = r<<4 | rune(d)
	}
	return r, 5
}

// cardRanges are the leading digits card issuers use, with the lengths of the cards they issue. The standard lets
// most of them go to 19 digits, but no such cards are in use, and a 64-bit identifier written out has 19.
var cardRanges = []struct{ low, high, digits, minLen, maxLen int }{
	{4, 4, 1, 16, 16},       // Visa
	{51, 55, 2, 16, 16},     // Mastercard
	{2221, 2720, 4, 16, 16}, // Mastercard
	{34, 34, 2, 15, 15},     // American Express
	{37, 37, 2, 15, 15},     // American Express
	{3528, 3589, 4, 16, 16}, // JCB
	{300, 305, 3, 14, 14},   // Diners Club
	{300, 305, 3, 16, 16},   // Diners Club
	{3095, 3095, 4, 14, 14}, // Diners Club
	{3095, 3095, 4, 16, 16}, // Diners Club
	{36, 36, 2, 14, 14},     // Diners Club
	{36, 36, 2, 16, 16},     // Diners Club
	{38, 39, 2, 14, 14},     // Diners Club
	{38, 39, 2, 16, 16},     // Diners Club
	{6011, 6011, 4, 16, 16}, // Discover
	{644, 649, 3, 16, 16},   // Discover
	{65, 65, 2, 16, 16},     // Discover, RuPay
	{60, 60, 2, 16, 16},     // RuPay
	{82, 82, 2, 16, 16},     // RuPay
	{508, 508, 3, 16, 16},   // RuPay
	{2200, 2204, 4, 16, 19}, // Mir
	{62, 62, 2, 16, 19},     // UnionPay
	{81, 81, 2, 16, 19},     // UnionPay
	{5018, 5018, 4, 13, 19}, // Maestro
	{5020, 5020, 4, 13, 19}, // Maestro
	{5038, 5038, 4, 13, 19}, // Maestro
	{5893, 5893, 4, 13, 19}, // Maestro
	{6304, 6304, 4, 13, 19}, // Maestro
	{6759, 6759, 4, 13, 19}, // Maestro
	{6761, 6763, 4, 13, 19}, // Maestro
}

// validCardNumber reports whether b (ASCII digits) is a card number: the leading digits and length of an issuer,
// and the check digit. The check digit alone passes one number in ten, and services send long numbers all the time
// (a time in milliseconds has 13 digits), so it alone would stop ordinary traffic.
func validCardNumber(b []byte) bool {
	if len(b) < 13 || len(b) > 19 {
		return false
	}
	for _, r := range cardRanges {
		lead := 0
		for _, c := range b[:r.digits] {
			lead = lead*10 + int(c-'0')
		}
		if lead >= r.low && lead <= r.high && len(b) >= r.minLen && len(b) <= r.maxLen {
			return luhnValid(b)
		}
	}
	return false
}

// decimalFraction reports whether the digits data[i:j] are the fraction of a decimal number a program wrote: 0.…
// anywhere, or any number standing as a value of its own in JSON or a form. Programs send coordinates and random
// values with 16 digits after the point. A number a person typed after a point ("No.4242…", "1.4242…") stands in
// a sentence, and is not one of these.
func decimalFraction(data []byte, i, j int) bool {
	k := i - 1
	if k < 1 || data[k] != '.' {
		return false
	}
	for k > 0 && data[k-1] >= '0' && data[k-1] <= '9' {
		k--
	}
	if k == i-1 {
		return false
	}
	if k == i-2 && data[k] == '0' && (k == 0 || !isWordByte(data[k-1])) {
		return true
	}
	if k > 0 && data[k-1] == '-' {
		k--
	}
	return k > 0 && bytes.IndexByte([]byte("[:,=("), data[k-1]) >= 0 && j < len(data) && bytes.IndexByte([]byte("],})&"), data[j]) >= 0
}
