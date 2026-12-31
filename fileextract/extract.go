package fileextract

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"unicode/utf8"
)

// ErrExtractionLimit means only a prefix could be inspected. Callers must apply
// their uninspectable-file policy, rather than treating that prefix as a clean file.
var ErrExtractionLimit = errors.New("file text extraction exceeds inspection budget")

// ErrNotRead means that a member of the form is a file of a kind that is not read here, such as an archive. The rest
// of the form was read.
var ErrNotRead = errors.New("the form carries a file of a kind that is not read")

// Extract returns the scannable plain text of an upload body for DLP inspection, and whether it inspected
// anything. For multipart/form-data it walks the parts — extracting recognized file parts (Office now, PDF via
// F3) and including text parts / plain form fields verbatim, skipping non-text binary parts. For a direct
// Office/PDF body it extracts the document text. For a plain text-like body it returns the body as-is.
// inspected=false means the body is a binary type this package does not inspect (the caller skips + logs it).
//
// Structured files are not streamable, so the caller passes a buffered (size-capped) body; extraction is also
// cap-bounded internally.
func Extract(contentType string, body []byte) (text string, inspected bool, err error) {
	mt, params, perr := mime.ParseMediaType(contentType)
	if perr != nil {
		mt = strings.ToLower(strings.TrimSpace(firstToken(contentType)))
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		return extractMultipart(body, params["boundary"])
	case IsOOXML("", contentType):
		t, e := ExtractOOXMLText(body)
		return t, true, e
	case IsPDF("", contentType):
		t, e := ExtractPDFText(body)
		return t, true, e
	case isTextLike(mt):
		return string(body), true, nil
	default:
		return "", false, nil
	}
}

// extractMultipart concatenates the scannable text of every part: recognized file parts are extracted, text
// parts and plain form fields are included verbatim, binary parts are skipped.
// A member that cannot be read to its end does not hide the others: their text is returned with the first error.
func extractMultipart(body []byte, boundary string) (all string, inspected bool, failed error) {
	if strings.TrimSpace(boundary) == "" {
		return "", false, errors.New("multipart boundary is missing")
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var sb strings.Builder
	// What parts in base64 hold as they were sent. It is no more than the body, so it does not count against what the
	// files may unpack to, and it comes last: it leaves nothing after it unread.
	var asSent strings.Builder
	defer func() { all += asSent.String() }()
	notRead := false
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return sb.String(), inspected, errors.New("malformed multipart upload")
		}
		partCT, filename := p.Header.Get("Content-Type"), p.FileName()
		data, err := io.ReadAll(io.LimitReader(p, DefaultMaxExtractedBytes+1))
		// Do not drain an over-budget part: the whole buffered upload is rejected
		// for inspection, and no partially inspected text is called successful.
		if err != nil {
			return sb.String(), inspected, errors.New("cannot read multipart member")
		}
		if len(data) > DefaultMaxExtractedBytes {
			return sb.String(), inspected, ErrExtractionLimit
		}
		if err := p.Close(); err != nil {
			return sb.String(), inspected, errors.New("cannot close multipart member")
		}
		if strings.EqualFold(strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding")), "base64") {
			// The receiver may ignore the label and keep the part as it came, so that is read too: digits alone are
			// valid base64, and decode to something else.
			sent := data
			var file bool
			if data, file = decodedPart(sent); file {
				notRead = true
			}
			if !bytes.Equal(data, sent) {
				asSent.Write(sent)
				asSent.WriteByte('\n')
				inspected = true
			}
		}
		if LooksLikeFile(data) && !IsOOXML(filename, partCT) && !IsPDF(filename, partCT) && !IsDocument(data) {
			notRead = true
		}
		var text string
		switch {
		case IsOOXML(filename, partCT):
			text, err = ExtractOOXMLText(data)
		case IsPDF(filename, partCT):
			text, err = ExtractPDFText(data)
		case IsDocument(data):
			text, _, err = ExtractDocument(data, DefaultMaxExtractedBytes)
		case partCT == "" || isTextLike(strings.ToLower(firstToken(partCT))) || strings.HasPrefix(http.DetectContentType(data), "text/"):
			// The type is the client's word: a browser on a computer with Excel calls a CSV application/vnd.ms-excel.
			text = string(data)
		default:
			continue // non-text binary formats remain outside extraction support
		}
		if err != nil && failed == nil {
			failed = fmt.Errorf("multipart member could not be inspected: %w", err)
		}
		inspected = true
		if len(text) == 0 {
			continue
		}
		if len(text)+1 > DefaultMaxExtractedBytes-sb.Len() {
			return sb.String(), inspected, ErrExtractionLimit
		}
		sb.WriteString(text)
		sb.WriteByte('\n')
	}
	if failed == nil && notRead {
		failed = ErrNotRead
	}
	return sb.String(), inspected, failed
}

// decodedPart undoes the base64 a part says it was sent in (Google Drive sends a small file this way).
// What does not decode to a document or to text stays as it came, and unread says that it is a file all the same, an
// archive for one.
func decodedPart(data []byte) (part []byte, unread bool) {
	compact := bytes.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '=' {
			return -1
		}
		return r
	}, data)
	out := make([]byte, base64.RawStdEncoding.DecodedLen(len(compact)))
	n, err := base64.RawStdEncoding.Decode(out, compact)
	if err != nil {
		return data, false
	}
	if !IsDocument(out[:n]) && !utf8.Valid(out[:n]) {
		return data, LooksLikeFile(out[:n])
	}
	return out[:n], false
}

// isTextLike reports whether a media type carries scannable text (mirrors the text gate; kept local so
// fileextract has no dependency on the detection engine).
func isTextLike(mt string) bool {
	switch {
	case strings.HasPrefix(mt, "text/"),
		mt == "application/json",
		strings.HasSuffix(mt, "+json"),
		mt == "application/x-www-form-urlencoded",
		mt == "application/xml",
		strings.HasSuffix(mt, "+xml"),
		mt == "application/csv",
		mt == "application/x-ndjson",
		mt == "application/graphql":
		return true
	default:
		return false
	}
}

// firstToken returns the media type before any ';' parameters.
func firstToken(contentType string) string {
	if i := strings.IndexByte(contentType, ';'); i >= 0 {
		return contentType[:i]
	}
	return contentType
}
