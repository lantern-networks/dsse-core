package dlp

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/fileextract"
)

func spreadsheet(t *testing.T, cells ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range [][2]string{{"[Content_Types].xml", "<Types/>"}, {"xl/sharedStrings.xml", "<sst><t>" + strings.Join(cells, "</t><t>") + "</t></sst>"}} {
		p, err := w.Create(f[0])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = p.Write([]byte(f[1]))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A spreadsheet is opened wherever it is in a body, and whatever the body is called.
func TestASpreadsheetIsOpenedWhateverItIsCalled(t *testing.T) {
	x := spreadsheet(t, "4242 4242 4242 4242", "4111111111111111", "4242424242424242")
	b64 := base64.StdEncoding.EncodeToString(x)
	broken := spreadsheet(t, "4242424242424242", "<unfinished")
	for name, tc := range map[string]struct {
		body              []byte
		contentType       string
		count             int
		readable, partial bool
	}{
		"under a form's type":      {x, "application/x-www-form-urlencoded;charset=utf-8", 2, true, false},
		"under no type":            {x, "", 2, true, false},
		"as octet-stream":          {x, "application/octet-stream", 2, true, false},
		"as text":                  {x, "text/plain", 2, true, false},
		"base64 in JSON":           {[]byte(`{"file":"` + b64 + `"}`), "application/json", 2, true, false},
		"base64 in a data URL":     {[]byte(`{"file":"data:x;base64,` + b64 + `"}`), "application/json", 2, true, false},
		"in a protobuf field":      {protoField(3, x), "application/proto", 2, true, false},
		"in a gRPC frame":          {framed(0, protoField(3, x)), "application/grpc", 2, true, false},
		"in a compressed frame":    {framed(1, gz(string(protoField(3, x)))), "application/grpc", 2, true, false},
		"one that does not finish": {broken, "application/octet-stream", 1, true, true},
	} {
		r := DetectBody(tc.body, tc.contentType, Options{})
		if len(r.Findings) != 1 || r.Findings[0].Count != tc.count || r.Readable != tc.readable || r.Incomplete != tc.partial {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// Many small archives that unpack to a great deal are read within one limit for the whole body.
	bomb := base64.StdEncoding.EncodeToString(spreadsheet(t, strings.Repeat(" ", unwrapMaxOutput/2)))
	if r := DetectBody([]byte(`["`+strings.Repeat(bomb+`","`, 40)+`"]`), "application/json", Options{}); !r.Incomplete {
		t.Errorf("forty archives: %+v", r)
	}
	budget, err := NewRetentionBudget(1<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	h := budget.Hold()
	if r := DetectBody(spreadsheet(t, strings.Repeat("word ", 400<<10)), "", Options{Hold: h}); !r.ResourceLimited {
		t.Errorf("without room: %+v", r)
	}
	if h.Size() != 0 {
		t.Errorf("%d bytes still charged", h.Size())
	}
}

// The text extracted from an uploaded Office file feeds the detector.
func TestExtractThenDetect(t *testing.T) {
	text, handled, err := fileextract.ExtractText("invoice.docx", "", spreadsheet(t, "invoice for 123456789018 and card 4111111111111111"))
	if err != nil || !handled {
		t.Fatalf("extract: handled=%v err=%v", handled, err)
	}
	if f := Detect([]byte(text), "text/plain"); len(f) != 2 {
		t.Errorf("extract->detect missed identifiers in the Office file: %+v", f)
	}
}
