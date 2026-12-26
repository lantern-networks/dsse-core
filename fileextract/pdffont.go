package fileextract

import (
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/dslipak/pdf"
	"golang.org/x/text/encoding/japanese"
)

// pdfFont turns the codes of a shown string into text and widths. Widths are in thousandths of the font size.
type pdfFont struct {
	composite bool
	vertical  bool
	unicode   *pdfToUnicode
	simple    pdf.TextEncoding // a simple font's own encoding, when it names no character map
	native    string           // the encoding whose codes are text themselves: "utf16", "sjis" or ""
	widths    map[int]float64
	fallback  float64
	scale     float64
	measured  bool // the widths are the font's, not a guess
}

func (t *pdfTextReader) newFont(v pdf.Value) *pdfFont {
	f := &pdfFont{widths: map[int]float64{}, scale: 0.001}
	if s := v.Key("ToUnicode"); s.Kind() == pdf.Stream {
		f.unicode = t.toUnicode(t.load(s))
	}
	encoding := v.Key("Encoding").Name()
	if v.Key("Subtype").Name() == "Type0" {
		f.composite, f.vertical = true, strings.HasSuffix(encoding, "-V")
		switch {
		case strings.Contains(encoding, "UTF16"), strings.Contains(encoding, "UCS2"):
			f.native = "utf16"
		case strings.Contains(encoding, "RKSJ"):
			f.native = "sjis"
		}
		descendant := v.Key("DescendantFonts").Index(0)
		f.fallback = 1000
		if dw := descendant.Key("DW"); !dw.IsNull() {
			f.fallback = dw.Float64()
		}
		if f.measured = strings.HasPrefix(encoding, "Identity"); f.measured {
			t.compositeWidths(f, descendant.Key("W"))
		}
		return f
	}
	f.simple = (&pdf.Font{V: v}).Encoder()
	if v.Key("Subtype").Name() == "Type3" {
		if m := v.Key("FontMatrix"); m.Len() == 6 && m.Index(0).Float64() != 0 {
			f.scale = m.Index(0).Float64()
		}
	}
	first, w := int(v.Key("FirstChar").Int64()), v.Key("Widths")
	for i := 0; i < w.Len() && i < 256; i++ {
		f.widths[first+i] = w.Index(i).Float64()
	}
	f.measured = w.Len() > 0
	f.fallback = v.Key("FontDescriptor").Key("MissingWidth").Float64()
	if !f.measured {
		f.fallback = 550
		if strings.Contains(v.Key("BaseFont").Name(), "Courier") {
			f.fallback = 600
		}
	}
	return f
}

// compositeWidths reads "first [w w w]" and "first last w" entries.
func (t *pdfTextReader) compositeWidths(f *pdfFont, w pdf.Value) {
	for i := 0; i+1 < w.Len(); {
		first, second := int(w.Index(i).Int64()), w.Index(i+1)
		if second.Kind() == pdf.Array {
			t.enter(second.Len())
			for k := 0; k < second.Len(); k++ {
				f.widths[first+k] = second.Index(k).Float64()
			}
			i += 2
			continue
		}
		width, last := w.Index(i+2).Float64(), min(int(second.Int64()), 0xffff)
		if first >= 0 && first <= last {
			t.enter(last - first + 1)
		}
		for c := first; c <= last && c >= 0; c++ {
			f.widths[c] = width
		}
		i += 3
	}
}

// code takes the next character code from raw.
func (f *pdfFont) code(raw string) (code uint32, size int) {
	size = 1
	if f.composite {
		size = 2
		switch {
		case f.native == "sjis":
			if c := raw[0]; c < 0x81 || c >= 0xa0 && c < 0xe0 || c > 0xfc {
				size = 1
			}
		case f.native == "" && f.unicode != nil:
			size = f.unicode.size(raw)
		}
	}
	size = min(size, len(raw))
	for i := 0; i < size; i++ {
		code = code<<8 | uint32(raw[i])
	}
	return code, size
}

func (f *pdfFont) text(code uint32, raw string) string {
	if f.unicode != nil {
		if s, ok := f.unicode.lookup(code); ok {
			return s
		}
	}
	switch {
	case f.native == "utf16":
		return utf16Text(raw)
	case f.native == "sjis":
		if s, err := japanese.ShiftJIS.NewDecoder().String(raw); err == nil {
			return s
		}
	case f.simple != nil:
		return f.simple.Decode(raw)
	}
	return "\uFFFD"
}

func (f *pdfFont) width(code uint32) float64 {
	if w, ok := f.widths[int(code)]; ok {
		return w * f.scale
	}
	return f.fallback * f.scale
}

func utf16Text(s string) string {
	units := make([]uint16, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		units = append(units, uint16(s[i])<<8|uint16(s[i+1]))
	}
	return string(utf16.Decode(units))
}

// pdfToUnicode is a font's ToUnicode character map.
type pdfToUnicode struct {
	spaces [5][][2]uint32 // code ranges by their length in bytes
	chars  map[uint32]string
	ranges []pdfCodeRange // sorted by first
}

type pdfCodeRange struct {
	first, last uint32
	to          string   // UTF-16 text of the first code; later codes count up from it
	each        pdfArray // or the text of each code
}

func (t *pdfTextReader) toUnicode(data []byte) *pdfToUnicode {
	m := &pdfToUnicode{chars: map[uint32]string{}}
	number := func(v any) (uint32, int, bool) {
		s, ok := v.(pdfString)
		if !ok || len(s) == 0 || len(s) > 4 {
			return 0, 0, false
		}
		var n uint32
		for i := 0; i < len(s); i++ {
			n = n<<8 | uint32(s[i])
		}
		return n, len(s), true
	}
	lex := &pdfLexer{data: data}
	var args []any
	for {
		var op pdfOperator
		var ok bool
		if op, args, ok = lex.operator(args); !ok {
			break
		}
		t.enter(len(args))
		switch op {
		case "endcodespacerange":
			for i := 0; i+1 < len(args); i += 2 {
				lo, size, ok1 := number(args[i])
				hi, _, ok2 := number(args[i+1])
				if ok1 && ok2 {
					if len(m.spaces[size]) == pdfMaxCodeSpaces { // every code is compared with each
						panic(ErrExtractionLimit)
					}
					m.spaces[size] = append(m.spaces[size], [2]uint32{lo, hi})
				}
			}
		case "endbfchar":
			for i := 0; i+1 < len(args); i += 2 {
				from, _, ok1 := number(args[i])
				if to, ok2 := args[i+1].(pdfString); ok1 && ok2 {
					m.chars[from] = utf16Text(string(to))
				}
			}
		case "endbfrange":
			for i := 0; i+2 < len(args); i += 3 {
				lo, _, ok1 := number(args[i])
				hi, _, ok2 := number(args[i+1])
				if !ok1 || !ok2 || hi < lo {
					continue
				}
				r := pdfCodeRange{first: lo, last: hi}
				switch to := args[i+2].(type) {
				case pdfString:
					r.to = string(to)
				case pdfArray:
					r.each = to
				}
				m.ranges = append(m.ranges, r)
			}
		}
	}
	t.cut = t.cut || lex.cut
	sort.SliceStable(m.ranges, func(i, j int) bool { return m.ranges[i].first < m.ranges[j].first })
	return m
}

func (m *pdfToUnicode) size(raw string) int {
	var code uint32
	for n := 1; n <= 4 && n <= len(raw); n++ {
		code = code<<8 | uint32(raw[n-1])
		for _, space := range m.spaces[n] {
			if space[0] <= code && code <= space[1] {
				return n
			}
		}
	}
	return 2
}

func (m *pdfToUnicode) lookup(code uint32) (string, bool) {
	if s, ok := m.chars[code]; ok {
		return s, true
	}
	i := sort.Search(len(m.ranges), func(i int) bool { return m.ranges[i].first > code }) - 1
	if i < 0 || code > m.ranges[i].last {
		return "", false
	}
	r := m.ranges[i]
	offset := code - r.first
	if r.each != nil {
		if int64(offset) < int64(len(r.each)) {
			if s, ok := r.each[offset].(pdfString); ok {
				return utf16Text(string(s)), true
			}
		}
		return "", false
	}
	if len(r.to) < 2 {
		return "", false
	}
	to := []byte(r.to)
	last := (uint32(to[len(to)-2])<<8 | uint32(to[len(to)-1])) + offset
	to[len(to)-2], to[len(to)-1] = byte(last>>8), byte(last)
	return utf16Text(string(to)), true
}
