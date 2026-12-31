package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A file that nobody could read goes through under a Block policy, unchanged, and leaves one record. A file that was
// read, a picture, and the later pieces of a file leave none.
func TestAFileLetThroughUnreadIsRecordedOnce(t *testing.T) {
	const xlsx = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	locked := append([]byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), bytes.Repeat([]byte{0, 0xff, 0x13, 0x88}, 3000)...)
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	f, err := zw.Create("list.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{0, 1, 2, 0xff})
	_ = zw.Close()
	var clean bytes.Buffer
	zw = zip.NewWriter(&clean)
	for name, text := range map[string]string{"[Content_Types].xml": "<Types/>", "xl/sharedStrings.xml": "<sst><si><t>nothing here</t></si></sst>"} {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(text))
	}
	_ = zw.Close()
	sheet := zipForDLPTest(t, "[Content_Types].xml", 100)
	form := func(contentType string, b []byte) []byte {
		return append(append([]byte("--BB\r\ncontent-disposition: form-data; name=\"f\"; filename=\"list\"\r\ncontent-type: "+contentType+"\r\n\r\n"), b...), []byte("\r\n--BB--")...)
	}
	encoded := func(contentType string, b []byte) []byte {
		return form(contentType+"\r\ncontent-transfer-encoding: base64", []byte(base64.StdEncoding.EncodeToString(b)))
	}
	big := func(first []byte) []byte {
		return append(bytes.Clone(first), make([]byte, edgeSWGHTTPEgressFileInspectCap+1)...)
	}
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\xff\xfe")
	const multi, octet = "multipart/form-data; boundary=BB", "application/octet-stream"
	for _, tc := range []struct {
		name, contentType string
		body              []byte
		reason            string
	}{
		{"locked, in a form", multi, form(xlsx, locked), "not_opened"},
		{"locked, in a form without a type", multi, form(octet, locked), "not_opened"},
		{"locked, as OneDrive sends it", octet, locked, "not_opened"},
		{"locked and large", octet, append(bytes.Clone(locked), make([]byte, dlpWholeBodyBytes)...), "not_opened"},
		{"archive", "application/zip", archive.Bytes(), "not_opened"},
		{"archive in a form", multi, form("application/zip", archive.Bytes()), "not_opened"},
		{"archive in a form, in base64", multi, encoded("application/zip", archive.Bytes()), "not_opened"},
		{"locked, in a form, in base64", multi, encoded(octet, locked), "not_opened"},
		{"picture in a form, in base64", multi, encoded("image/png", png), ""},
		{"spreadsheet with nothing in it, in a form, in base64", multi, encoded(xlsx, clean.Bytes()), ""},
		{"first piece of a spreadsheet", octet, sheet[:len(sheet)/2], "not_opened"},
		{"later piece of a spreadsheet", octet, sheet[len(sheet)/2:], ""},
		{"too large", octet, big([]byte("PK\x03\x04")), "too_large"},
		{"too large, in a form", multi, big([]byte("--BB\r\n")), "too_large"},
		{"large video", octet, big([]byte("\x00\x00\x00\x18ftypmp42\xff")), ""},
		{"picture", "image/png", png, ""},
		{"picture in a form", multi, form("image/png", png), ""},
		{"spreadsheet with nothing in it", octet, clean.Bytes(), ""},
		{"spreadsheet with nothing in it, in a form", multi, form(xlsx, clean.Bytes()), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, store := newDLPTestConfig(t)
			req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/", bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "app", "block", "credit_card"))
			if got, err := io.ReadAll(req.Body); err != nil || !bytes.Equal(got, tc.body) {
				t.Fatalf("%d of %d bytes left, %v", len(got), len(tc.body), err)
			}
			hook.finalizeObserve(context.Background())
			hook.closeGuard()
			var reasons []string
			for _, e := range store.ListByTenant("tenant-a") {
				if *e.FindingType != "dlp_not_inspected" || e.Metadata["dlp_action"] != "not_inspected" || e.Metadata["dlp_destination"] == nil {
					t.Fatalf("recorded %v %v", *e.FindingType, e.Metadata)
				}
				reasons = append(reasons, e.Metadata["dlp_not_inspected_reason"].(string))
			}
			if strings.Join(reasons, ",") != tc.reason {
				t.Fatalf("recorded %q, want %q", reasons, tc.reason)
			}
		})
	}
}

// What was found is still stopped, and a refused file has no second record that says it went through.
func TestARefusedFileIsNotRecordedAsLetThrough(t *testing.T) {
	config, store := newDLPTestConfig(t)
	config.DLPBlockUninspectableFiles = true
	body := append([]byte("\xD0\xCF\x11\xE0"), make([]byte, 100)...)
	req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "app", "block", "credit_card"))
	if !hook.blocked() {
		t.Fatal("not refused")
	}
	hook.finalizeObserve(context.Background())
	for _, e := range store.ListByTenant("tenant-a") {
		if *e.FindingType == "dlp_not_inspected" {
			t.Fatal("a refused file was recorded as let through")
		}
	}
}
