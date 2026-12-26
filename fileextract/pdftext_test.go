package fileextract

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// buildPDF assembles a file from its objects; object 1 is the catalogue.
func buildPDF(objects ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects))
	for i, object := range objects {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, object)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, offset := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	return b.Bytes()
}

func pdfStreamObject(dictionary, body string) string {
	return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dictionary, len(body), body)
}

const (
	catalog   = "<< /Type /Catalog /Pages 2 0 R >>"
	onePage   = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
	helvetica = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
)

func onePagePDF(content string) []byte {
	return buildPDF(catalog, onePage,
		"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		pdfStreamObject("", content), helvetica)
}

func pdfText(t *testing.T, data []byte) string {
	t.Helper()
	text, err := ExtractPDFText(data)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// A table's cells are pieces of text at positions, with nothing between them in the file. Read as one run, a card
// number is part of the customer number after it, and no longer a card number.
func TestAPDFTableKeepsItsCellsApart(t *testing.T) {
	const card = "4111 1111 1111 1111"
	for name, c := range map[string]struct{ content, want string }{
		"cells of a row": {
			"BT /F1 10 Tf 50 700 Td (" + card + ") Tj ET BT /F1 10 Tf 200 700 Td (SMP-123456) Tj ET", card + " SMP-123456\n"},
		"rows": {
			"BT /F1 10 Tf 50 700 Td (" + card + ") Tj 0 -12 Td (SMP-123456) Tj ET", card + "\nSMP-123456\n"},
		"next line operators": {
			"BT /F1 10 Tf 12 TL 50 700 Td (" + card + ") Tj (SMP-123456) ' 0 0 (SMP-654321) \" ET", card + "\nSMP-123456\nSMP-654321\n"},
		"moved by the page's own matrix": {
			"q 1 0 0 1 50 700 cm BT /F1 10 Tf (" + card + ") Tj ET Q q 1 0 0 1 50 600 cm BT /F1 10 Tf (SMP-123456) Tj ET Q", card + "\nSMP-123456\n"},
		"one number in several pieces": {
			"BT /F1 10 Tf 50 700 Td [(41) 20 (11) -10 (111111111111)] TJ ET", "4111111111111111\n"},
		"words set apart by position": {
			"BT /F1 10 Tf 50 700 Td [(SMP-123456) -3000 (SMP-654321)] TJ ET", "SMP-123456 SMP-654321\n"},
		"a box for each digit": {
			"BT /F1 10 Tf 50 700 Td (1) Tj 20 0 Td (2) Tj 20 0 Td (3) Tj 20 0 Td (4) Tj ET", "1234\n"},
		"text on its side": {
			"BT /F1 10 Tf 0 1 -1 0 300 100 Tm (" + card + ") Tj 0 1 -1 0 300 300 Tm (SMP-123456) Tj ET", card + " SMP-123456\n"},
		"text after a picture in the page": {
			"BI /W 2 /H 2 /BPC 8 /CS /G ID (<\x01[ EI BT /F1 10 Tf 50 700 Td (SMP-123456) Tj ET", "SMP-123456\n"},
		"glyphs that say what they stand for": {
			"BT /F1 10 Tf 50 700 Td /Span << /ActualText <FEFF756A53F7> >> BDC (x) Tj (x) Tj EMC ET", "\u756a\u53f7\n"},
	} {
		if got := pdfText(t, onePagePDF(c.content)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestPDFTextOutsideThePagesOneStreamIsRead(t *testing.T) {
	font := "/Resources << /Font << /F1 5 0 R >> >>"
	show := func(s string) string { return "BT /F1 10 Tf 50 700 Td (" + s + ") Tj ET" }
	for name, data := range map[string][]byte{
		"several streams": buildPDF(catalog, onePage,
			"<< /Type /Page /Parent 2 0 R "+font+" /Contents [4 0 R 6 0 R] >>",
			pdfStreamObject("", "q"), helvetica, pdfStreamObject("", show("SMP-123456"))),
		"a form": buildPDF(catalog, onePage,
			"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /X1 6 0 R >> >> /Contents 4 0 R >>",
			pdfStreamObject("", "/X1 Do"), helvetica, pdfStreamObject("/Type /XObject /Subtype /Form "+font, show("SMP-123456"))),
		"a filled-in field": buildPDF(catalog, onePage,
			"<< /Type /Page /Parent 2 0 R "+font+" /Annots [<< /Subtype /Widget /AP << /N 6 0 R >> >>] >>",
			"null", helvetica, pdfStreamObject("/Type /XObject /Subtype /Form "+font, show("SMP-123456"))),
		"a field that no one has drawn": buildPDF(catalog, onePage,
			"<< /Type /Page /Parent 2 0 R /Annots [<< /Subtype /Widget /V (SMP-123456) >>] >>"),
	} {
		if got := pdfText(t, data); got != "SMP-123456\n" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Every page may call a different font F1.
func TestAPDFFontIsKnownByMoreThanItsName(t *testing.T) {
	mapped := func(unicode string) string {
		return pdfStreamObject("", "1 begincodespacerange <0000> <FFFF> endcodespacerange 1 beginbfrange <0001> <0009> <"+unicode+"> endbfrange")
	}
	face := func(object int) string {
		return fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /A /Encoding /Identity-H /ToUnicode %d 0 R /DescendantFonts [<< /DW 500 >>] >>", object)
	}
	page := func(face int) string {
		return fmt.Sprintf("<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 %d 0 R >> >> /Contents 5 0 R >>", face)
	}
	data := buildPDF(catalog, "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>", page(6), page(7),
		pdfStreamObject("", "BT /F1 10 Tf 50 700 Td <000100020003> Tj ET"), face(8), face(9), mapped("0031"), mapped("756A"))
	if got := pdfText(t, data); got != "123\n\u756a\u756b\u756c\n" {
		t.Errorf("%q", got)
	}
}

func TestAJapanesePDFFontWithoutACharacterMapIsRead(t *testing.T) {
	for encoding, code := range map[string]string{"90ms-RKSJ-H": "94D48D8631", "UniJIS-UTF16-H": "756A53F70031"} {
		data := buildPDF(catalog, onePage,
			"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
			pdfStreamObject("", "BT /F1 10 Tf 50 700 Td <"+code+"> Tj ET"),
			"<< /Type /Font /Subtype /Type0 /BaseFont /A /Encoding /"+encoding+" /DescendantFonts [<< /DW 1000 >>] >>")
		if got := pdfText(t, data); got != "\u756a\u53f71\n" {
			t.Errorf("%s: %q", encoding, got)
		}
	}
}

// A form can draw itself, or a form that draws two that draw two more.
func TestAPDFThatDrawsWithoutEndIsRefused(t *testing.T) {
	data := buildPDF(catalog, onePage,
		"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /X1 5 0 R >> >> /Contents 4 0 R >>",
		pdfStreamObject("", "/X1 Do"),
		pdfStreamObject("/Type /XObject /Subtype /Form /Resources << /XObject << /X1 5 0 R >> >>", strings.Repeat("/X1 Do ", 10)))
	if _, err := ExtractPDFText(data); !errors.Is(err, ErrExtractionLimit) {
		t.Fatalf("got %v, want the extraction limit", err)
	}
}

// What could be read is returned, and the error says that it is not all: a policy may refuse such a file.
func TestAPDFReadInPartSaysSo(t *testing.T) {
	const first, second = "BT /F1 10 Tf 50 700 Td (SMP-123456) Tj ET ", " BT /F1 10 Tf 50 600 Td (SMP-654321) Tj ET"
	var packed bytes.Buffer
	z := zlib.NewWriter(&packed)
	_, _ = z.Write([]byte(first))
	_ = z.Flush()
	_, _ = z.Write([]byte(second))
	page := "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"
	for name, data := range map[string][]byte{
		"a stream that breaks off":   buildPDF(catalog, onePage, page, pdfStreamObject("/Filter /FlateDecode", packed.String()[:packed.Len()-4]), helvetica),
		"nested too deep":            onePagePDF(first + strings.Repeat("[", pdfMaxNesting+1) + second),
		"nested too deep, by names":  onePagePDF(first + strings.Repeat("<</A", pdfMaxNesting+1) + second),
		"an image without an end":    onePagePDF(first + "BI /W 1 ID x" + second),
		"more operands than it uses": onePagePDF(first + strings.Repeat("/", pdfMaxOperands+1) + second),
		"a filter nobody knows": buildPDF(catalog, "<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>", page, pdfStreamObject("", first), helvetica,
			"<< /Type /Page /Parent 2 0 R /Contents 7 0 R >>", pdfStreamObject("/Filter /Unknown", second)),
	} {
		text, err := ExtractPDFText(data)
		if err == nil || !strings.HasPrefix(text, "SMP-123456") {
			t.Errorf("%s: %q, %v", name, text, err)
		}
	}
	if text, err := ExtractPDFText(onePagePDF(first + "ID" + second)); err != nil || text != "SMP-123456\nSMP-654321\n" {
		t.Errorf("an image that never began: %q, %v", text, err)
	}
}

// One code can stand for a long text. What is made of it is counted as it is made, and not made at all when the
// section says what its glyphs stand for.
func TestAPDFCodeThatStandsForALongTextIsCountedAsItIsRead(t *testing.T) {
	long := strings.Repeat("0041", 1<<17)
	data := func(content string) []byte {
		return buildPDF(catalog, onePage,
			"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
			pdfStreamObject("", content),
			"<< /Type /Font /Subtype /Type0 /BaseFont /A /Encoding /Identity-H /ToUnicode 6 0 R /DescendantFonts [<< /DW 500 >>] >>",
			pdfStreamObject("", "1 begincodespacerange <0000> <FFFF> endcodespacerange 1 beginbfchar <0001> <"+long+"> endbfchar"))
	}
	show := "BT /F1 10 Tf 50 700 Td <" + strings.Repeat("0001", 4096) + "> Tj ET"
	allocated := func(content string) (uint64, string, error) {
		file := data(content)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		text, err := ExtractPDFText(file)
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc, text, err
	}
	if n, _, err := allocated(show); !errors.Is(err, ErrExtractionLimit) || n > 512<<20 {
		t.Errorf("%d MiB allocated, %v", n>>20, err)
	}
	if n, text, err := allocated("/Span << /ActualText (SMP-123456) >> BDC " + show + " EMC"); err != nil || text != "SMP-123456\n" || n > 64<<20 {
		t.Errorf("%d MiB allocated, %q, %v", n>>20, text[:min(len(text), 40)], err)
	}
}

// A few bytes can name a wide range of widths, again and again.
func TestAPDFWidthTableIsBounded(t *testing.T) {
	data := buildPDF(catalog, onePage,
		"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		pdfStreamObject("", "BT /F1 10 Tf 50 700 Td <0001> Tj ET"),
		"<< /Type /Font /Subtype /Type0 /BaseFont /A /Encoding /Identity-H /DescendantFonts [<< /W ["+strings.Repeat("0 65535 1 ", 1000)+"] >>] >>")
	if _, err := ExtractPDFText(data); !errors.Is(err, ErrExtractionLimit) {
		t.Fatalf("got %v, want the extraction limit", err)
	}
}

func FuzzExtractPDFText(f *testing.F) {
	f.Add(onePagePDF("BT /F1 10 Tf 50 700 Td [(41) 20 <3131>] TJ ET"))
	f.Add(onePagePDF("BI ID EI << /A [ ( \\"))
	f.Fuzz(func(t *testing.T, content []byte) {
		if len(content) > 1<<16 {
			return
		}
		_, _ = ExtractPDFText(onePagePDF(string(content)))
		defer func() {
			if p := recover(); p != nil && p != any(ErrExtractionLimit) {
				panic(p)
			}
		}()
		(&pdfTextReader{}).toUnicode(content)
	})
}
