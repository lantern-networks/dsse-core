package fileextract

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/dslipak/pdf"
)

const pdfContentType = "application/pdf"

// IsPDF reports whether a file (by content type and/or filename) is a PDF.
func IsPDF(filename, contentType string) bool {
	if strings.ToLower(strings.TrimSpace(firstToken(contentType))) == pdfContentType {
		return true
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(filename)), ".pdf")
}

// ExtractPDFText extracts the text layer of a PDF. dslipak/pdf (pure Go, BSD-licensed, rsc.io/pdf lineage — no
// CGo, no external process) opens the file and its objects; pdfTextReader reads the text and where it stands. Cap-bounded. A scanned/image PDF has no text layer and yields
// nothing (OCR is out of scope). Encrypted, malformed or over-budget PDFs return an error, with the text that could be read, so the
// caller can apply its configured uninspectable-file policy. The extractor libraries can panic on adversarial input, so it is recover-guarded —
// a bad PDF must never crash the Edge.
func ExtractPDFText(data []byte) (text string, err error) {
	return extractPDFText(data, DefaultMaxExtractedBytes)
}

func extractPDFText(data []byte, maxBytes int) (text string, err error) {
	defer func() {
		if r := recover(); r != nil {
			text, err = "", fmt.Errorf("pdf extract recovered from panic: %v", r)
		}
	}()
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", err
	}
	text, err = readPDFText(r, maxBytes)
	if len(text) > maxBytes {
		return text[:maxBytes], ErrExtractionLimit
	}
	return text, err
}
