package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A file inside a form is stopped however the browser wrote it: under a type that does not say what it is, and in
// base64, as Google Drive sends a small file. What is not a document or text leaves as it came.
func TestAFileInAFormIsReadAsItWasSent(t *testing.T) {
	const xlsx = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	sheet := zipForDLPTest(t, "[Content_Types].xml", 100)
	csv := []byte("id,card\r\n1,4111111111111111\r\n")
	wrapped := func(b []byte) []byte {
		var out strings.Builder
		for s := base64.StdEncoding.EncodeToString(b); s != ""; {
			n := min(76, len(s))
			out.WriteString(s[:n] + "\r\n")
			s = s[n:]
		}
		return []byte(out.String())
	}
	encoded := func(b []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(b)) }
	for _, tc := range []struct {
		name, contentType, transfer string
		body                        []byte
		stops                       bool
	}{
		{"spreadsheet in base64", xlsx, "base64", encoded(sheet), true},
		{"spreadsheet in base64 lines", xlsx, "BASE64", wrapped(sheet), true},
		{"spreadsheet in base64, no useful type", "application/octet-stream", "base64", encoded(sheet), true},
		{"spreadsheet that only says base64", xlsx, "base64", sheet, true},
		{"CSV in base64", "text/csv", "base64", encoded(csv), true},
		{"CSV in base64, called Excel", "application/vnd.ms-excel", "base64", wrapped(csv), true},
		{"CSV that only says base64", "text/csv", "base64", csv, true},
		{"digits that only say base64", "text/plain", "base64", []byte("4111111111111111"), true},
		{"digits that also decode to text", "text/plain", "base64", []byte("4420442044200408"), true},
		{"digits that also decode to text, no useful type", "application/octet-stream", "base64", []byte("4420442044200408"), true},
		{"digits that also decode to text, called a picture", "image/png", "base64", []byte("4420442044200408"), true},
		{"text without a number, in base64", "text/plain", "base64", encoded([]byte("a letter to a friend")), false},
		{"CSV called Excel", "application/vnd.ms-excel", "", csv, true},
		{"CSV called octet-stream", "application/octet-stream", "", csv, true},
		{"picture", "image/png", "base64", encoded([]byte("\x89PNG\r\n\x1a\n\x00\x00\xff\xfe")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			body.WriteString("--BB\r\ncontent-type: application/json\r\n\r\n{\"title\":\"x\"}\r\n--BB\r\n")
			if tc.transfer != "" {
				body.WriteString("content-transfer-encoding: " + tc.transfer + "\r\n")
			}
			body.WriteString("content-type: " + tc.contentType + "\r\n\r\n")
			body.Write(tc.body)
			body.WriteString("\r\n--BB--")
			config, _ := newDLPTestConfig(t)
			req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/", bytes.NewReader(body.Bytes()))
			req.Header.Set("Content-Type", `multipart/related; boundary="BB"`)
			hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card"))
			defer hook.closeGuard()
			if hook.blocked() != tc.stops {
				t.Fatalf("blocked=%v, skipped as %q", hook.blocked(), hook.skipReason)
			}
			if !tc.stops {
				if got, err := io.ReadAll(req.Body); err != nil || !bytes.Equal(got, body.Bytes()) {
					t.Fatalf("%d of %d bytes left, %v", len(got), body.Len(), err)
				}
			}
		})
	}
}

// Reading a part both ways uses up nothing of what the parts after it may take.
func TestAPartReadBothWaysHidesNoPartAfterIt(t *testing.T) {
	filler := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("nothing to see here, "), 15<<20/21))
	for name, card := range map[string]string{"stops": "4111111111111111", "goes": "none"} {
		body := "--BB\r\ncontent-transfer-encoding: base64\r\ncontent-type: text/plain\r\n\r\n" + filler +
			"\r\n--BB\r\ncontent-type: text/csv\r\n\r\nid,card\r\n1," + card + "\r\n--BB--"
		config, _ := newDLPTestConfig(t)
		req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/", strings.NewReader(body))
		req.Header.Set("Content-Type", `multipart/form-data; boundary="BB"`)
		hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card"))
		if hook.blocked() != (name == "stops") {
			t.Errorf("%s: blocked=%v, skipped as %q", name, hook.blocked(), hook.skipReason)
		}
		hook.closeGuard()
	}
}
