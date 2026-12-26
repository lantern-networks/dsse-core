package dlp

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"strings"
	"testing"
)

func protoField(number int, value []byte) []byte {
	out := binary.AppendUvarint(nil, uint64(number)<<3|2)
	return append(binary.AppendUvarint(out, uint64(len(value))), value...)
}

func protoVarint(number int, value uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(nil, uint64(number)<<3), value)
}

func framed(flag byte, message []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(message))), message...)
}

func TestDetectBodyLooksAtTheTextABodyCarries(t *testing.T) {
	const card = "4242 4242 4242 4242"
	const prompt = "Réécrivez cette note en une ligne. Carte " + card + " débitée deux fois."
	customer, errs := NewClassifierSet([]ClassifierSpec{{Name: "customer", Kind: ClassifierRegex, Pattern: "SMP-[0-9]{6}"}})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	message := func(text string) []byte {
		inner := append(protoVarint(1, 7), protoField(2, []byte(text))...)
		return append(protoField(1, []byte("ea63c0de")), protoField(4, inner)...)
	}
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	_, _ = z.Write(message(prompt))
	_ = z.Close()
	form := func(v string) []byte { return []byte("count=1&ofs=1&req0___data__=" + url.QueryEscape(v)) }
	const formType = "application/x-www-form-urlencoded;charset=UTF-8"

	for name, c := range map[string]struct {
		body []byte
		typ  string
		want map[IdentifierType]int
	}{
		"json, after a newline":             {[]byte(`{"t":"card:\n4242424242424242"}`), "application/json", map[IdentifierType]int{CreditCard: 1}},
		"json, after an escaped kana":       {[]byte(`{"t":"\u30ab\u30fc\u30c94242424242424242"}`), "application/json", map[IdentifierType]int{CreditCard: 1}},
		"json in json":                      {[]byte(`{"t":"{\"x\":\"\\u30c94242424242424242\\n\"}"}`), "application/json", map[IdentifierType]int{CreditCard: 1}},
		"json, seen both ways":              {[]byte(`{"t":"` + card + `\n` + `"}`), "application/json", map[IdentifierType]int{CreditCard: 1}},
		"form, plus for a space":            {form(prompt), formType, map[IdentifierType]int{CreditCard: 1}},
		"form, percent for a space":         {[]byte("t=" + strings.ReplaceAll(url.QueryEscape(prompt), "+", "%20")), formType, map[IdentifierType]int{CreditCard: 1}},
		"protobuf":                          {message(prompt), "application/proto", map[IdentifierType]int{CreditCard: 1}},
		"protobuf, unnamed type":            {message(prompt), "application/octet-stream", map[IdentifierType]int{CreditCard: 1}},
		"protobuf, the card alone":          {message("4242424242424242"), "application/proto", map[IdentifierType]int{CreditCard: 1}},
		"protobuf, a customer number":       {message("SMP-204816 é"), "application/proto", map[IdentifierType]int{"customer": 1}},
		"connect frame":                     {framed(0, message(prompt)), "application/connect+proto", map[IdentifierType]int{CreditCard: 1}},
		"connect frame, compressed":         {framed(1, zipped.Bytes()), "application/connect+proto", map[IdentifierType]int{CreditCard: 1}},
		"connect json, compressed":          {framed(1, gz(`{"t":"`+prompt+`"}`)), "application/connect+json", map[IdentifierType]int{CreditCard: 1}},
		"two frames":                        {append(framed(0, message("SMP-204816")), framed(0, message(prompt))...), "application/grpc-web+proto", map[IdentifierType]int{CreditCard: 1, "customer": 1}},
		"grpc-web in base64":                {[]byte(base64.StdEncoding.EncodeToString(framed(0, message(prompt)))), "application/grpc-web-text", map[IdentifierType]int{CreditCard: 1}},
		"protobuf in base64 in a form":      {form(base64.StdEncoding.EncodeToString(message(prompt))), formType, map[IdentifierType]int{CreditCard: 1}},
		"the same, URL-safe base64":         {form(base64.URLEncoding.EncodeToString(message(prompt + "???>>>"))), formType, map[IdentifierType]int{CreditCard: 1}},
		"text in base64 in json":            {[]byte(`{"file":"` + base64.StdEncoding.EncodeToString([]byte("a,b\n"+card)) + `"}`), "application/json", map[IdentifierType]int{CreditCard: 1}},
		"printable protobuf in base64":      {[]byte(`{"d":"` + base64.StdEncoding.EncodeToString(protoField(1, []byte("4242424242424242"+strings.Repeat(" x", 16)))) + `"}`), "application/json", map[IdentifierType]int{CreditCard: 1}},
		"clearer as it was sent":            {[]byte(`{"t":"4111111111111111 4242424242424242\u0030"}`), "application/json", map[IdentifierType]int{CreditCard: 2}},
		"a customer number alone in base64": {[]byte(`{"id":"` + base64.StdEncoding.EncodeToString([]byte("SMP-204816")) + `","n":1}`), "application/json", map[IdentifierType]int{"customer": 1}},
		"the same, one more character":      {[]byte(`{"id":"` + base64.StdEncoding.EncodeToString([]byte("SMP-204816.")) + `"}`), "application/json", map[IdentifierType]int{"customer": 1}},
		"the same, without padding":         {[]byte(`{"id":"` + base64.RawURLEncoding.EncodeToString([]byte("SMP-204816")) + `"}`), "application/json", map[IdentifierType]int{"customer": 1}},
		"the same, in a form":               {[]byte("a=1&id=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("SMP-204816"))) + "&b=2"), formType, map[IdentifierType]int{"customer": 1}},
		"the same, in a protobuf":           {message(base64.StdEncoding.EncodeToString([]byte("SMP-204816"))), "application/proto", map[IdentifierType]int{"customer": 1}},
		"an ordinary protobuf":              {message("Comment résumer un procès-verbal ?"), "application/proto", nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := DetectBody(c.body, c.typ, Options{Classifiers: customer})
			if !r.Readable || r.Incomplete {
				t.Fatalf("readable=%v incomplete=%v", r.Readable, r.Incomplete)
			}
			got := r.Findings
			counts := map[IdentifierType]int{}
			for _, f := range got {
				counts[f.Type] = f.Count
			}
			if len(counts) != len(c.want) {
				t.Fatalf("found %v, want %v", counts, c.want)
			}
			for typ, n := range c.want {
				if counts[typ] != n {
					t.Fatalf("found %v, want %v", counts, c.want)
				}
			}
		})
	}
}

func gz(s string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(s))
	_ = z.Close()
	return b.Bytes()
}

// A field that begins with the number and is as long as a letter's or digit's code: read as text, the length byte
// stands against the number and hides it. The nested message must be opened whatever its length is.
func TestDetectBodyFindsANumberAtTheStartOfAFieldOfAnyLength(t *testing.T) {
	for n := 16; n < 400; n++ {
		text := "4242424242424242" + strings.Repeat(" x", (n-16)/2) + strings.Repeat(".", n%2)
		body := protoField(1, protoField(1, []byte(text)))
		if got := DetectBody(body, "application/proto", Options{}).Findings; len(got) != 1 || got[0].Count != 1 {
			t.Fatalf("length %d: found %v", len(text), got)
		}
	}
	// Digits alone can read as a message of numbers.
	for _, card := range []string{"5105105105105100", "5555555555554444", "378282246310005", "30569309025904"} {
		if got := DetectBody(protoField(3, []byte(card)), "application/proto", Options{}).Findings; len(got) != 1 {
			t.Fatalf("%s: found %v", card, got)
		}
	}
}

func TestDetectBodyLeavesOtherBinaryAlone(t *testing.T) {
	for name, body := range map[string][]byte{
		"png":             []byte("\x89PNG\r\n\x1a\n4242424242424242"),
		"cut short":       protoField(1, []byte("4242424242424242"))[:12],
		"a broken frame":  framed(0, protoField(1, []byte("4242424242424242")))[:20],
		"unknown packing": framed(1, []byte("\x00\x01\x02 4242424242424242")),
		"nothing":         nil,
	} {
		if r := DetectBody(body, "application/octet-stream", Options{}); r.Readable || r.Incomplete || len(r.Findings) != 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// Whatever arrives, looking at it must end, and must not crash.
func FuzzDetectBody(f *testing.F) {
	f.Add([]byte(`{"t":"\\u30c9\ud83d\ude00\u"}`), "application/json")
	f.Add(framed(1, gz("x")), "application/connect+proto")
	f.Add(protoField(1, protoField(2, []byte("4242424242424242"))), "application/proto")
	f.Add([]byte("a=%zz%4&b=+%"), "application/x-www-form-urlencoded")
	f.Fuzz(func(t *testing.T, body []byte, contentType string) { DetectBody(body, contentType, Options{}) })
}

func TestACardNumberHasAnIssuer(t *testing.T) {
	for _, number := range []string{
		"4242424242424242", "5555555555554444", "2223003122003222", "378282246310005",
		"6011111111111117", "3530111333300000", "3566 0020 2036 0505", "30569309025904", "38520000023237", "6200000000000005",
		"No.4242424242424242", "1.4242424242424242", "(card.4242424242424242)",
	} {
		if got := Detect([]byte("x "+number+" y"), "text/plain"); len(got) == 0 || got[len(got)-1].Type != CreditCard {
			t.Errorf("%s was not found: %v", number, got)
		}
	}
	for _, other := range []string{
		`{"ts":1798244998629}`,                              // a time in milliseconds
		`{"ts":1798244998620007}`,                           // and in microseconds
		`{"r":0.4242424242424242}`,                          // a random value
		`[[-12.4242424242424242,7],[103.4242424242424242]]`, // coordinates
		`x=5.4242424242424242&y=1`,
		`{"id":4611686018427387900}`, // a 64-bit identifier
		`{"id":7000000000000005}`, `{"id":42424242424242}`,
	} {
		for _, f := range Detect([]byte(other), "application/json") {
			if f.Type == CreditCard {
				t.Errorf("%s was taken for a card number", other)
			}
		}
	}
	if !luhnValid([]byte("1798244998629")) || !luhnValid([]byte("1798244998620007")) || !luhnValid([]byte("4611686018427387900")) || !luhnValid([]byte("7000000000000005")) || !luhnValid([]byte("42424242424242")) {
		t.Error("the numbers above must pass the check digit, or they show nothing")
	}
}

// A body that carries more than was looked at says so, and keeps what was found.
func TestDetectBodySaysWhenItDidNotReachTheEnd(t *testing.T) {
	card := protoField(1, []byte("4242 4242 4242 4242"))
	fill := func(n int) []byte { return []byte(gz(strings.Repeat("x", n))) }
	nest := func(depth int) []byte {
		b := []byte("4242 4242 4242 4242")
		for range depth {
			b = []byte(base64.StdEncoding.EncodeToString(b))
		}
		return b
	}
	broken := gz(strings.Repeat("a card 4242 4242 4242 4242, ", 400))
	for name, c := range map[string]struct {
		body       []byte
		typ        string
		incomplete bool
		found      int
	}{
		"unpacks to the limit":             {append(framed(0, card), framed(1, fill(unwrapMaxOutput-64))...), "application/grpc", false, 1},
		"unpacks to one more":              {append(framed(0, card), framed(1, fill(unwrapMaxOutput+1))...), "application/grpc", true, 1},
		"a message past the limit":         {append(framed(1, fill(unwrapMaxOutput)), framed(1, gz(string(card)))...), "application/grpc", true, 0},
		"a packed part that is broken":     {framed(1, broken[:len(broken)-9]), "application/grpc", true, 1},
		"a second frame that is cut short": {append(framed(0, card), framed(0, card)[:12]...), "application/grpc", true, 1},
		"a second frame that is not gzip":  {append(framed(0, card), framed(1, []byte("\x00\x01 not gzip"))...), "application/connect+proto", true, 1},
		"a frame after one that is not":    {append(framed(1, []byte("\x00\x01 not gzip")), framed(0, card)...), "application/grpc", true, 1},
		"cut short in grpc-web-text":       {[]byte(base64.StdEncoding.EncodeToString(append(framed(0, card), framed(0, card)[:12]...))), "application/grpc-web-text", true, 1},
		"not frames, and not said to be":   {append(framed(0, card), 9, 9, 9, 9, 9, 9), "application/octet-stream", false, 0},
		"packed as deep as it goes":        {nest(unwrapMaxDepth), "text/plain", false, 1},
		"packed deeper":                    {nest(unwrapMaxDepth + 1), "text/plain", true, 0},
	} {
		r := DetectBody(c.body, c.typ, Options{})
		if r.Incomplete != c.incomplete || len(r.Findings) != c.found || r.ResourceLimited {
			t.Errorf("%s: %+v", name, r)
		}
		for _, f := range r.Findings {
			if f.AtLeast != c.incomplete {
				t.Errorf("%s: %+v", name, f)
			}
		}
	}
}

func TestUnwrappingIsChargedAndGivenBack(t *testing.T) {
	budget := &RetentionBudget{perStream: 1 << 19, process: 1 << 19}
	body := []byte(`{"t":"` + strings.Repeat(`x\n`, 1<<18) + `4242424242424242"}`)
	hold := budget.Hold()
	if r := DetectBody(body, "application/json", Options{Hold: hold}); !r.ResourceLimited || !r.Incomplete {
		t.Fatalf("%+v", r)
	}
	if used := budget.Status().UsedBytes; used != 0 {
		t.Fatalf("%d bytes still charged", used)
	}
	budget.perStream, budget.process = 8<<20, 8<<20
	if r := DetectBody(body, "application/json", Options{Hold: hold}); r.Incomplete || len(r.Findings) != 1 || budget.Status().UsedBytes != 0 {
		t.Fatalf("%+v, %d bytes still charged", r, budget.Status().UsedBytes)
	}
	hold.Release()
	if hold.Grow(1) == nil {
		t.Fatal("a released reservation grew")
	}
}

// A path is as it was written: the letter after its backslash begins the name.
func TestAnIdentifierAfterABackslashIsCounted(t *testing.T) {
	ids, errs := NewClassifierSet([]ClassifierSpec{{Name: "reference", Kind: ClassifierRegex, Pattern: `ref-[0-9]{6}`}})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	for body, want := range map[string]int{
		`see C:\files\ref-123456 and C:\files\ref-123457`: 2,
		`see ref-123456`:                1,
		`{"t":"C:\\files\\ref-123456"}`: 1,
		`{"t":"one\nref-123456"}`:       1,
	} {
		for _, contentType := range []string{"text/plain", "application/json", "application/octet-stream"} {
			if r := DetectBody([]byte(body), contentType, Options{Classifiers: ids}); len(r.Findings) != 1 || r.Findings[0].Count != want {
				t.Errorf("%s as %s: %+v, want %d", body, contentType, r, want)
			}
		}
	}
}

// The same address on two lines of a JSON string is one address, also as it was sent.
func TestTheLetterOfAnEscapeIsNotPartOfAnAddress(t *testing.T) {
	for body, want := range map[string]int{
		`{"t":"person@example.test\nperson@example.test"}`:              1,
		`{"t":"\u3042person@example.test person@example.test"}`:         1,
		`{"t":"person@example.test\nnina@example.test"}`:                2,
		`{"t":"{\"x\":\"person@example.test\\nperson@example.test\"}"}`: 1,
	} {
		if r := DetectBody([]byte(body), "application/json", Options{}); len(r.Findings) != 1 || r.Findings[0].Count != want {
			t.Errorf("%s: %+v, want %d", body, r, want)
		}
	}
}
