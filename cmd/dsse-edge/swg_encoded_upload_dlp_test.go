package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func encodeForDLPTest(t *testing.T, coding string, body []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	var w io.WriteCloser
	switch coding {
	case "gzip", "x-gzip":
		w = gzip.NewWriter(&out)
	case "br":
		w = brotli.NewWriter(&out)
	case "deflate":
		w = zlib.NewWriter(&out)
	case "raw deflate":
		w, _ = flate.NewWriter(&out, flate.DefaultCompression)
	case "zstd":
		w, _ = zstd.NewWriter(&out)
	default:
		return body
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// A compressed upload is inspected for what it says, and forwarded as it came.
func TestDLPInspectsCompressedUploads(t *testing.T) {
	secret := []byte(`{"text":"card ` + webSocketTestCard + `"}`)
	plain := []byte(`{"text":"an ordinary question"}`)
	padding := bytes.Repeat([]byte("plain words "), edgeSWGHTTPEgressFileInspectCap/12+1)
	docx, docxType := dlpMultipartDocx(t, "card "+webSocketTestCard)
	gz := func(b []byte) []byte { return encodeForDLPTest(t, "gzip", b) }
	for _, tc := range []struct {
		name, encoding, contentType string
		body                        []byte
		strict                      bool // -dlp-block-uninspectable-files
		blocked, found              bool
	}{
		{"gzip", "gzip", "application/json", gz(secret), false, true, true},
		{"x-gzip", "X-GZIP", "application/json", gz(secret), false, true, true},
		{"brotli", "br", "application/json", encodeForDLPTest(t, "br", secret), false, true, true},
		{"deflate", "deflate", "application/json", encodeForDLPTest(t, "deflate", secret), false, true, true},
		{"raw deflate", "deflate", "application/json", encodeForDLPTest(t, "raw deflate", secret), false, true, true},
		{"zstd", "zstd", "application/json", encodeForDLPTest(t, "zstd", secret), false, true, true},
		{"two codings", "gzip, zstd", "application/json", encodeForDLPTest(t, "zstd", gz(secret)), false, true, true},
		{"text labelled as a stream", "gzip", "application/octet-stream", gz(secret), false, true, true},
		{"a compressed form with a file", "gzip", docxType, gz([]byte(docx)), false, true, true},
		{"a second gzip member", "gzip", "application/json", append(gz(plain), gz(secret)...), false, true, true},
		{"nothing to find", "gzip", "application/json", gz(plain), true, false, false},
		{"plain text labelled gzip", "gzip", "application/json", secret, false, true, true},
		{"plain text labelled with an unknown coding", "aws-chunked", "application/json", secret, false, true, true},
		{"large plain text labelled gzip", "gzip", "application/json", append(bytes.Clone(padding), secret...), false, true, true},
		{"cut short", "gzip", "application/json", gz(secret)[:20], false, false, false},
		{"cut short, strict", "gzip", "application/json", gz(secret)[:20], true, true, false},
		{"cut short after the value", "gzip", "application/json", gz(append(bytes.Clone(secret), padding...))[:2000], false, true, true},
		{"grows past the cap after the value", "gzip", "application/json", gz(append(bytes.Clone(secret), padding...)), false, true, true},
		{"a byte after gzip", "gzip", "application/json", append(gz(secret), 'x'), false, true, true},
		{"a byte after brotli", "br", "application/json", append(encodeForDLPTest(t, "br", secret), 'x'), false, true, true},
		{"a byte after deflate", "deflate", "application/json", append(encodeForDLPTest(t, "deflate", secret), 'x'), false, true, true},
		{"a byte after zstd", "zstd", "application/json", append(encodeForDLPTest(t, "zstd", secret), 'x'), false, true, true},
		{"bytes after brotli, strict", "br", "application/json", append(encodeForDLPTest(t, "br", plain), secret...), true, true, false},
		{"bytes after deflate, strict", "deflate", "application/json", append(encodeForDLPTest(t, "deflate", plain), secret...), true, true, false},
		{"bytes after raw deflate, strict", "deflate", "application/json", append(encodeForDLPTest(t, "raw deflate", plain), secret...), true, true, false},
		{"bytes after the content, strict", "zstd", "application/json", append(encodeForDLPTest(t, "zstd", plain), secret...), true, true, false},
		{"grows past the cap, strict", "gzip", "application/json", gz(append(bytes.Clone(padding), secret...)), true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, store := newDLPTestConfig(t)
			config.DLPBlockUninspectableFiles = tc.strict
			req := httptest.NewRequest(http.MethodPost, "https://ai.example.com/chat", bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			req.Header.Set("Content-Encoding", tc.encoding)
			hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "app", "block", "credit_card"))
			defer hook.closeGuard()
			var forwarded []byte
			if !hook.blocked() {
				forwarded, _ = io.ReadAll(req.Body)
			}
			if hook.blocked() != tc.blocked {
				t.Fatalf("blocked = %t, want %t", hook.blocked(), tc.blocked)
			}
			if !tc.blocked && !bytes.Equal(forwarded, tc.body) {
				t.Fatal("the upload was changed on its way")
			}
			if tc.blocked && strings.Contains(string(forwarded), webSocketTestCard) {
				t.Fatal("the detected value left")
			}
			if tc.blocked {
				hook.respondBlocked(httptest.NewRecorder(), req)
			}
			ev := dlpEventByFindingType(store.ListByTenant("tenant-a"), "dlp_match")
			if tc.found && (ev == nil || len(ev.Metadata["dlp_identifier_types"].([]string)) != 1) {
				t.Fatalf("the finding was not recorded: %+v", ev)
			}
		})
	}
}

func TestWebSocketTrafficIsCounted(t *testing.T) {
	edgeSide, origin := net.Pipe()
	defer origin.Close()
	c := &countedWebSocket{ReadWriteCloser: edgeSide}
	go func() { _, _ = io.CopyN(io.Discard, origin, 5); _, _ = origin.Write([]byte("answer")) }()
	if _, err := io.Copy(c, strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 6)); err != nil {
		t.Fatal(err)
	}
	if c.sent.Load() != 5 || c.received.Load() != 6 {
		t.Fatalf("sent %d, received %d", c.sent.Load(), c.received.Load())
	}
}
