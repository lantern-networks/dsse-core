package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/dlp"
)

// A spreadsheet is stopped or recorded whatever type it is sent under, small or large, with or without a length, and
// compressed or not. Text of unknown length is only inspected as it passes. A body that is not a document leaves as it came.
func TestASpreadsheetIsInspectedUnderAnyType(t *testing.T) {
	sheet := func(filler int) []byte { return zipForDLPTest(t, "[Content_Types].xml", filler) }
	small, large := sheet(100), sheet(dlpWholeBodyBytes+100)
	for _, tc := range []struct {
		name, contentType, encoding string
		body                        []byte
		noLength                    bool
	}{
		{"small, as a form", "application/x-www-form-urlencoded;charset=utf-8", "", small, false},
		{"small, without a type", "", "", small, false},
		{"small, compressed", "application/octet-stream", "gzip", encodeForDLPTest(t, "gzip", small), false},
		{"small, without a length", "application/octet-stream", "", small, true},
		{"large, as a form", "application/x-www-form-urlencoded;charset=utf-8", "", large, false},
		{"large, as octet-stream", "application/octet-stream", "", large, false},
	} {
		for _, action := range []string{"block", "observe"} {
			t.Run(tc.name+", "+action, func(t *testing.T) {
				config, store := newDLPTestConfig(t)
				budget, err := dlp.NewRetentionBudget(64<<20, 64<<20)
				if err != nil {
					t.Fatal(err)
				}
				config.DLPRetentionBudget = budget
				req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/upload/", bytes.NewReader(tc.body))
				req.Header.Set("Content-Type", tc.contentType)
				if tc.encoding != "" {
					req.Header.Set("Content-Encoding", tc.encoding)
				}
				if tc.noLength {
					req.ContentLength = -1
				}
				hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", action, "credit_card"))
				defer hook.closeGuard()
				if hook.blocked() != (action == "block") {
					t.Fatalf("blocked=%v", hook.blocked())
				}
				if action == "block" {
					return
				}
				if got, err := io.ReadAll(req.Body); err != nil || !bytes.Equal(got, tc.body) {
					t.Fatalf("%d of %d bytes left, %v", len(got), len(tc.body), err)
				}
				hook.finalizeObserve(context.Background())
				if ev := dlpEventByFindingType(store.ListByTenant("tenant-a"), "dlp_match"); ev == nil {
					t.Fatal("not recorded")
				}
			})
		}
	}
	// Not a document: a large body leaves as it came, also under a type that is looked at as it passes.
	config, _ := newDLPTestConfig(t)
	plain := bytes.Repeat([]byte("ordinary "), 1<<19)
	req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/upload/", bytes.NewReader(plain))
	req.Header.Set("Content-Type", "text/plain")
	hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card"))
	defer hook.closeGuard()
	if got, err := io.ReadAll(req.Body); err != nil || !bytes.Equal(got, plain) || hook.blocked() {
		t.Fatalf("%d of %d bytes left, %v, blocked=%v", len(got), len(plain), err, hook.blocked())
	}
}

// zipForDLPTest is a ZIP archive with a card number in a sheet; what makes it a document is the member's name.
func zipForDLPTest(t *testing.T, member string, filler int) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	add := func(name, text string) {
		p, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = p.Write([]byte(text))
	}
	noise := make([]byte, filler)
	_, _ = rand.Read(noise)
	add("xl/media/image1.png", string(noise))
	add(member, "<Types/>")
	add("xl/worksheets/sheet1.xml", "<c><v>"+webSocketTestCard+"</v></c>")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// When the policy a rule names is gone, what the policy would have been asked about is refused, and nothing else is.
func TestAMissingPolicyRefusesADocumentUnderAnyType(t *testing.T) {
	oversize := append([]byte("PK\x03\x04"), make([]byte, edgeSWGHTTPEgressFileInspectCap)...)
	for _, tc := range []struct {
		name             string
		body             []byte
		noLength, strict bool
		refused          bool
	}{
		{"small", zipForDLPTest(t, "[Content_Types].xml", 100), false, false, true},
		{"small, without a length", zipForDLPTest(t, "[Content_Types].xml", 100), true, false, true},
		{"large", zipForDLPTest(t, "[Content_Types].xml", dlpWholeBodyBytes+100), false, false, true},
		{"an archive", zipForDLPTest(t, "notes.xml", 100), true, false, false},
		{"a large archive", zipForDLPTest(t, "notes.xml", dlpWholeBodyBytes+100), false, false, false},
		{"too large to open", oversize, false, false, false},
		{"too large to open, where such files are refused", oversize, false, true, true},
		{"a picture", append([]byte("\x89PNG\r\n\x1a\n\x00"), make([]byte, 600)...), true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, _ := newDLPTestConfig(t)
			config.DLPBlockUninspectableFiles = tc.strict
			budget, err := dlp.NewRetentionBudget(128<<20, 128<<20)
			if err != nil {
				t.Fatal(err)
			}
			config.DLPRetentionBudget = budget
			req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/upload/", bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/octet-stream")
			if tc.noLength {
				req.ContentLength = -1
			}
			dec := dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card")
			dec.Actions[0].Metadata["dlp_policy_id"] = "removed"
			hook := installEdgeSWGHTTPEgressDLP(req, config, dec)
			if hook.blocked() != tc.refused {
				t.Fatalf("refused=%v", hook.blocked())
			}
			if got, err := io.ReadAll(req.Body); !tc.refused && (err != nil || !bytes.Equal(got, tc.body)) {
				t.Fatalf("%d of %d bytes left, %v", len(got), len(tc.body), err)
			}
			_ = req.Body.Close()
			hook.closeGuard()
			if used := budget.Status().UsedBytes; used != 0 {
				t.Fatalf("%d bytes still charged", used)
			}
		})
	}
}

// What a broken file still says is inspected, and the rest of a form with it.
func TestAFileReadInPartIsInspectedForWhatItSays(t *testing.T) {
	pdf := "%PDF-1.4\nnot one"
	form := "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.pdf\"\r\nContent-Type: application/pdf\r\n\r\n" + pdf +
		"\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n%s\r\n--b--\r\n"
	for _, tc := range []struct {
		note            string
		strict, stopped bool
	}{{webSocketTestCard, false, true}, {"nothing", false, false}, {"nothing", true, true}} {
		config, _ := newDLPTestConfig(t)
		config.DLPBlockUninspectableFiles = tc.strict
		body := strings.Replace(form, "%s", tc.note, 1)
		req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/upload/", strings.NewReader(body))
		req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
		hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card"))
		if hook.blocked() != tc.stopped {
			t.Errorf("%+v: stopped=%v", tc, hook.blocked())
		}
		if len(hook.fileFindings) > 0 && !hook.fileFindings[0].AtLeast {
			t.Errorf("%+v: the count reads as the whole of it", tc)
		}
		hook.closeGuard()
	}
}
