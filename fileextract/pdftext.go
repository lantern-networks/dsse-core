package fileextract

import (
	"errors"
	"io"
	"math"
	"strings"

	"github.com/dslipak/pdf"
)

const (
	// A stream unpacks to at most this much, and a document's streams, counted each time one is drawn, to at most
	// pdfMaxDrawnBytes: a small file can name a form a million times.
	pdfMaxStreamBytes = 32 << 20
	pdfMaxDrawnBytes  = 128 << 20
	pdfFormCost       = 1 << 10
	pdfMaxFormDepth   = 12
	// The entries of a document's character maps and width tables, and the code ranges of one map.
	pdfMaxFontEntries = 1 << 22
	pdfMaxCodeSpaces  = 1 << 10
)

type pdfMatrix [6]float64

// mul applies m first and then n.
func (m pdfMatrix) mul(n pdfMatrix) pdfMatrix {
	return pdfMatrix{
		m[0]*n[0] + m[1]*n[2], m[0]*n[1] + m[1]*n[3],
		m[2]*n[0] + m[3]*n[2], m[2]*n[1] + m[3]*n[3],
		m[4]*n[0] + m[5]*n[2] + n[4], m[4]*n[1] + m[5]*n[3] + n[5],
	}
}

type pdfTextState struct {
	ctm                                 pdfMatrix
	font                                *pdfFont
	size, char, word, scale, lead, rise float64
}

// pdfTextReader draws a document's pages without a picture: it keeps what each piece of text says and where it
// stands. A PDF has no words, cells or lines, only pieces at positions, so those are what tell a card number from
// the customer number in the next cell.
type pdfTextReader struct {
	fonts   map[string]*pdfFont
	entries int
	drawn   int
	limit   int
	cut     bool // some of the document could not be read

	state   pdfTextState
	saved   []pdfTextState
	tm, tlm pdfMatrix
	marked  int     // how many marked sections are open
	actual  *string // the text that the outermost of them to name one says it stands for
	speaker int     // which of them that is

	out    strings.Builder
	piece  strings.Builder
	begun  bool       // whether the line has a piece
	last   byte       // how the last of them ended
	single bool       // whether that was all of it
	placed bool       // whether a piece has been placed since the last page began
	end    [2]float64 // where the last piece ended
	along  [2]float64 // the direction it ran in
	em     float64    // its size on the page
	exact  bool       // its width was the font's own
	chars  int
}

var errPDFCut = errors.New("part of the PDF could not be read")

// readPDFText returns the text of the pages. With an error it is the text that could be read.
func readPDFText(r *pdf.Reader, limit int) (string, error) {
	t := &pdfTextReader{fonts: map[string]*pdfFont{}, limit: limit}
	var err error
	for i := 1; i <= r.NumPage() && err == nil; i++ {
		err = t.tryPage(r, i)
	}
	if (err == nil || err == io.EOF) && t.cut {
		err = errPDFCut
	}
	if err == io.EOF {
		err = nil
	}
	return pdfLigatures.Replace(t.out.String()), err
}

// tryPage draws one page. The library panics on what it cannot read: the page ends there and the others are still
// drawn. Past a limit nothing more is.
func (t *pdfTextReader) tryPage(r *pdf.Reader, i int) (err error) {
	defer func() {
		if p := recover(); p != nil {
			if t.cut = true; p == any(ErrExtractionLimit) {
				err = ErrExtractionLimit
			}
			t.newLine()
			t.placed = false
		}
	}()
	page := r.Page(i)
	if page.V.IsNull() {
		return io.EOF // the document counts more pages than it has
	}
	t.page(page)
	return nil
}

// enter counts what is about to be put in a font's tables.
func (t *pdfTextReader) enter(n int) {
	if t.entries += n; t.entries > pdfMaxFontEntries {
		panic(ErrExtractionLimit)
	}
}

// A typeset page draws some letter pairs as one glyph.
var pdfLigatures = strings.NewReplacer("\uFB00", "ff", "\uFB01", "fi", "\uFB02", "fl", "\uFB03", "ffi", "\uFB04", "ffl")

func (t *pdfTextReader) page(page pdf.Page) {
	identity := pdfMatrix{1, 0, 0, 1, 0, 0}
	start := func() {
		t.state, t.saved = pdfTextState{ctm: identity, scale: 1}, nil
		t.tm, t.tlm = identity, identity
		t.marked, t.actual = 0, nil
	}
	start()
	contents := page.V.Key("Contents")
	if contents.Kind() == pdf.Array {
		for i := 0; i < contents.Len(); i++ {
			t.draw(contents.Index(i), page.Resources(), 0)
		}
	} else if contents.Kind() == pdf.Stream {
		t.draw(contents, page.Resources(), 0)
	}
	annotations := page.V.Key("Annots")
	for i := 0; i < annotations.Len(); i++ {
		note := annotations.Index(i)
		shown := note.Key("AP").Key("N")
		if shown.Kind() == pdf.Dict { // one appearance for each state
			shown = shown.Key(note.Key("AS").Name())
		}
		start()
		t.newLine()
		if shown.Kind() == pdf.Stream {
			t.form(shown, page.Resources(), 0)
			continue
		}
		for _, key := range []string{"V", "Contents"} {
			t.write(note.Key(key).Text())
			t.newLine()
		}
	}
	t.newLine()
	t.placed = false
}

// load returns a stream's decoded bytes and counts them against the document.
func (t *pdfTextReader) load(v pdf.Value) []byte {
	body := v.Reader()
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, pdfMaxStreamBytes+1))
	if t.drawn += len(data); len(data) > pdfMaxStreamBytes || t.drawn > pdfMaxDrawnBytes {
		panic(ErrExtractionLimit)
	}
	t.cut = t.cut || err != nil
	return data
}

func (t *pdfTextReader) form(v, inherited pdf.Value, depth int) {
	if t.drawn += pdfFormCost; depth > pdfMaxFormDepth || t.drawn > pdfMaxDrawnBytes {
		panic(ErrExtractionLimit)
	}
	state, saved, tm, tlm := t.state, t.saved, t.tm, t.tlm
	if m := v.Key("Matrix"); m.Len() == 6 {
		var own pdfMatrix
		for i := range own {
			own[i] = m.Index(i).Float64()
		}
		t.state.ctm = own.mul(t.state.ctm)
	}
	resources := v.Key("Resources")
	if resources.IsNull() {
		resources = inherited
	}
	t.saved = nil
	t.draw(v, resources, depth+1)
	t.state, t.saved, t.tm, t.tlm = state, saved, tm, tlm
}

func (t *pdfTextReader) font(v pdf.Value) *pdfFont {
	if v.Kind() != pdf.Dict {
		return nil
	}
	// Written out, the dictionary names the objects it points to, so two fonts called F1 are told apart.
	key := v.String()
	f, ok := t.fonts[key]
	if !ok {
		f = t.newFont(v)
		t.fonts[key] = f
	}
	return f
}

func (t *pdfTextReader) draw(stream, resources pdf.Value, depth int) {
	lex := &pdfLexer{data: t.load(stream)}
	var args []any
	num := func(i int) float64 {
		if i < len(args) {
			n, _ := args[i].(float64)
			return n
		}
		return 0
	}
	str := func(i int) string {
		if i >= 0 && i < len(args) {
			s, _ := args[i].(pdfString)
			return string(s)
		}
		return ""
	}
	name := func(i int) string {
		if i < len(args) {
			n, _ := args[i].(pdfName)
			return string(n)
		}
		return ""
	}
	move := func(x, y float64) {
		t.tlm = pdfMatrix{1, 0, 0, 1, x, y}.mul(t.tlm)
		t.tm = t.tlm
	}
	image := false
	defer func() { t.cut = t.cut || lex.cut }()
	for {
		var op pdfOperator
		var ok bool
		if op, args, ok = lex.operator(args); !ok {
			return
		}
		s := &t.state
		switch op {
		case "q":
			if len(t.saved) < 1<<16 {
				t.saved = append(t.saved, *s)
			}
		case "Q":
			if n := len(t.saved); n > 0 {
				t.state, t.saved = t.saved[n-1], t.saved[:n-1]
			}
		case "cm":
			s.ctm = pdfMatrix{num(0), num(1), num(2), num(3), num(4), num(5)}.mul(s.ctm)
		case "BT":
			t.tm = pdfMatrix{1, 0, 0, 1, 0, 0}
			t.tlm = t.tm
		case "Tf":
			s.font, s.size = t.font(resources.Key("Font").Key(name(0))), num(1)
		case "gs":
			if f := resources.Key("ExtGState").Key(name(0)).Key("Font"); f.Len() == 2 {
				s.font, s.size = t.font(f.Index(0)), f.Index(1).Float64()
			}
		case "Tc":
			s.char = num(0)
		case "Tw":
			s.word = num(0)
		case "Tz":
			s.scale = num(0) / 100
		case "TL":
			s.lead = num(0)
		case "Ts":
			s.rise = num(0)
		case "Td":
			move(num(0), num(1))
		case "TD":
			s.lead = -num(1)
			move(num(0), num(1))
		case "Tm":
			t.tlm = pdfMatrix{num(0), num(1), num(2), num(3), num(4), num(5)}
			t.tm = t.tlm
		case "T*":
			move(0, -s.lead)
		case "Tj":
			t.show(str(0))
		case "'":
			move(0, -s.lead)
			t.show(str(0))
		case "\"":
			s.word, s.char = num(0), num(1)
			move(0, -s.lead)
			t.show(str(2))
		case "TJ":
			if len(args) > 0 {
				items, _ := args[0].(pdfArray)
				for _, item := range items {
					switch x := item.(type) {
					case pdfString:
						t.show(string(x))
					case float64:
						t.advance(-x / 1000 * s.size)
					}
				}
			}
		case "BMC":
			t.marked++
		case "BDC":
			if t.marked++; t.actual == nil {
				t.actual, t.speaker = actualText(args, resources), t.marked
				if t.actual != nil {
					if t.drawn += len(*t.actual); t.drawn > pdfMaxDrawnBytes { // a short name can stand for a long text
						panic(ErrExtractionLimit)
					}
				}
			}
		case "EMC":
			if t.marked > 0 {
				if t.actual != nil && t.speaker == t.marked {
					t.actual = nil
				}
				t.marked--
			}
		case "BI":
			image = true
		case "ID":
			if image {
				lex.skipInlineImage()
			}
			image = false
		case "Do":
			if x := resources.Key("XObject").Key(name(0)); x.Key("Subtype").Name() == "Form" {
				t.form(x, resources, depth)
			}
		}
	}
}

// actualText returns the text that a marked section says its glyphs stand for.
func actualText(args []any, resources pdf.Value) *string {
	if len(args) < 2 {
		return nil
	}
	switch properties := args[1].(type) {
	case pdfDict:
		if s, ok := properties["ActualText"].(pdfString); ok {
			text := string(s)
			if strings.HasPrefix(text, "\xfe\xff") {
				text = utf16Text(text[2:])
			}
			return &text
		}
	case pdfName:
		if v := resources.Key("Properties").Key(string(properties)).Key("ActualText"); v.Kind() == pdf.String {
			text := v.Text()
			return &text
		}
	}
	return nil
}

// advance moves along the line by an amount in unscaled text space.
func (t *pdfTextReader) advance(by float64) {
	if t.state.font != nil && t.state.font.vertical {
		t.tm = pdfMatrix{1, 0, 0, 1, 0, by}.mul(t.tm)
		return
	}
	t.tm = pdfMatrix{1, 0, 0, 1, by * t.state.scale, 0}.mul(t.tm)
}

func (t *pdfTextReader) show(raw string) {
	s := &t.state
	if s.font == nil || raw == "" {
		return
	}
	from := t.tm.mul(s.ctm)
	along := [2]float64{from[0], from[1]}
	if s.font.vertical {
		along = [2]float64{-from[2], -from[3]}
	}
	length := math.Hypot(along[0], along[1])
	if length == 0 {
		length = 1
	}
	along[0], along[1] = along[0]/length, along[1]/length
	em := math.Abs(s.size) * length
	t.place([2]float64{from[4], from[5]}, em)
	if t.actual != nil { // said once, for all the glyphs in the section
		t.write(*t.actual)
		*t.actual = ""
	}
	for len(raw) > 0 {
		code, size := s.font.code(raw)
		if t.actual == nil {
			t.write(s.font.text(code, raw[:size])) // one code can stand for a long text, so each is counted
		}
		by := s.font.width(code)*s.size + s.char
		if size == 1 && raw[0] == ' ' {
			by += s.word
		}
		if s.font.vertical {
			by = -s.size - s.char
		}
		t.advance(by)
		raw = raw[size:]
	}
	to := t.tm.mul(s.ctm)
	t.end, t.along, t.em, t.exact, t.placed = [2]float64{to[4], to[5]}, along, em, s.font.measured, true
}

// place decides whether text at a position goes on from the last piece, starts the next cell or word, or starts a
// line.
func (t *pdfTextReader) place(at [2]float64, em float64) {
	if !t.placed {
		return
	}
	dx, dy := at[0]-t.end[0], at[1]-t.end[1]
	gap, off := dx*t.along[0]+dy*t.along[1], dx*t.along[1]-dy*t.along[0]
	size := math.Max(t.em, em)
	wide := 0.2
	if !t.exact {
		wide = 1
	}
	switch {
	case math.Abs(off) > size/2:
		t.newLine()
	case gap > wide*size || gap < -size:
		t.newPiece()
	}
}

func (t *pdfTextReader) write(s string) {
	if t.chars += len(s); t.chars > t.limit {
		panic(ErrExtractionLimit)
	}
	t.piece.WriteString(s)
}

// newPiece writes the piece out, after a space when another stands before it on the line. Single digits that stand
// apart are one number, the way a form has a box for each digit.
func (t *pdfTextReader) newPiece() {
	if t.piece.Len() == 0 {
		return
	}
	s := t.piece.String()
	t.piece.Reset()
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	if t.begun && s[0] != ' ' && t.last != ' ' && !(len(s) == 1 && t.single && digit(s[0]) && digit(t.last)) {
		t.out.WriteByte(' ')
	}
	t.out.WriteString(s)
	t.begun, t.last, t.single = true, s[len(s)-1], len(s) == 1
}

func (t *pdfTextReader) newLine() {
	t.newPiece()
	if t.begun {
		t.out.WriteByte('\n')
	}
	t.begun = false
}
