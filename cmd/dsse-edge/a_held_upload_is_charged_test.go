package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/dlp"
	"github.com/lantern-networks/dsse-core/inspection"
)

// tinyDLPRetention is a budget of the smallest size there is.
func tinyDLPRetention(t *testing.T) *dlp.RetentionBudget {
	t.Helper()
	budget, err := dlp.NewRetentionBudget(512<<10, 512<<10)
	if err != nil {
		t.Fatal(err)
	}
	return budget
}

func resourceRefusals(store *inspection.Store) int {
	n := 0
	for _, e := range store.ListByTenant("tenant-a") {
		if e.FindingType != nil && *e.FindingType == "dlp_inspection_resource_exhausted" {
			n++
		}
	}
	return n
}

// A body that is read whole waits in memory, so it is charged like the ones the streaming guard holds.
func TestAWholeBodyIsChargedWhileItWaits(t *testing.T) {
	budget := tinyDLPRetention(t)
	for _, tc := range []struct {
		name, action, body string
		refused            bool
	}{
		{"block, fits", "block", strings.Repeat("ordinary text ", 7000), false},
		{"block, does not fit", "block", strings.Repeat("ordinary text ", 80000), true},
		{"observe, does not fit", "observe", strings.Repeat("ordinary text ", 80000) + webSocketTestCard, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, store := newDLPTestConfig(t)
			config.DLPRetentionBudget = budget
			req := httptest.NewRequest(http.MethodPost, "https://ai.example.com/chat", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "text/plain")
			hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", tc.action, "credit_card"))
			if hook.blocked() != tc.refused {
				t.Fatalf("blocked = %v, want %v", hook.blocked(), tc.refused)
			}
			if !tc.refused && budget.Status().UsedBytes == 0 {
				t.Fatal("the waiting body was not charged")
			}
			got, err := io.ReadAll(req.Body)
			if tc.refused {
				if len(got) != 0 || !errors.Is(err, dlp.ErrBlocked) {
					t.Fatalf("%d bytes left, err %v", len(got), err)
				}
				rec := httptest.NewRecorder()
				hook.respondBlocked(rec, req)
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "dlp_inspection_resource_exhausted") {
					t.Fatalf("answered %d %s", rec.Code, rec.Body)
				}
			} else if string(got) != tc.body {
				t.Fatal("the upload was changed on its way")
			}
			hook.closeGuard()
			hook.finalizeObserve(context.Background())
			if n := resourceRefusals(store); (n == 1) != tc.refused {
				t.Fatalf("%d resource refusals recorded", n)
			}
			if found := dlpEventByFindingType(store.ListByTenant("tenant-a"), "dlp_match") != nil; found != (tc.action == "observe") {
				t.Fatalf("a detection was recorded: %v", found)
			}
			if used := budget.Status().UsedBytes; used != 0 {
				t.Fatalf("%d bytes still charged", used)
			}
		})
	}
}

func TestAWebSocketMessageIsChargedWhileItWaits(t *testing.T) {
	budget := tinyDLPRetention(t)
	text := strings.Repeat("ordinary text ", 80000)
	oneByte := func(n int) []byte {
		frames := [][]byte{clientFrame(false, 1, "x")}
		for range n {
			frames = append(frames, clientFrame(false, 0, "x"))
		}
		return bytes.Join(append(frames, clientFrame(true, 0, "")), nil)
	}
	empty := bytes.Repeat(clientFrame(false, 0, ""), 9000)
	for _, tc := range []struct {
		name, action string
		frames       []byte
		refused      bool
	}{
		{"block, a long message", "block", clientFrame(true, 1, text), true},
		{"block, many small frames", "block", oneByte(9000), true},
		{"block, frames without payload", "block", append(clientFrame(false, 1, ""), empty...), true},
		{"block, pings inside a message", "block", append(clientFrame(false, 1, "x"), bytes.Repeat(clientFrame(true, 9, "ping"), 9000)...), true},
		{"observe, a long message", "observe", clientFrame(true, 1, text), false},
		{"observe, many small frames", "observe", oneByte(9000), false},
		{"observe, frames without payload", "observe", append(append(clientFrame(false, 1, ""), empty...), clientFrame(true, 0, "")...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, events := newDLPTestConfig(t)
			config.DLPRetentionBudget = budget
			tun := startWebSocketDLPTunnel(t, config, events, dlpDecWithInspect("d", "tenant-a", "", tc.action, "credit_card"))
			if tc.refused {
				go func() { _, _ = tun.client.Write(tc.frames) }()
				tun.wantStopped(t, websocketClosePolicyViolation)
				if n := len(tun.atOrigin.Bytes()); n != 0 {
					t.Fatalf("%d bytes left", n)
				}
			} else {
				tun.send(t, tc.frames)
				waitForWebSocket(t, "the message", func() bool { return len(tun.atOrigin.Bytes()) == len(tc.frames) })
				if !bytes.Equal(tun.atOrigin.Bytes(), tc.frames) {
					t.Fatal("the frames were changed on their way")
				}
			}
			waitForWebSocket(t, "the charge to be given back", func() bool { return budget.Status().UsedBytes == 0 })
			if n := resourceRefusals(events); (n == 1) != tc.refused {
				t.Fatalf("%d resource refusals recorded", n)
			}
		})
	}
}

// A body packed deeper than is unwrapped was not inspected to its end: refused where such files are, and otherwise
// sent on as it came.
func TestABodyPackedTooDeepIsNotCalledInspected(t *testing.T) {
	packed := []byte(webSocketTestCard)
	for range 8 {
		packed = []byte(base64.StdEncoding.EncodeToString(packed))
	}
	for _, strict := range []bool{false, true} {
		config, events := newDLPTestConfig(t)
		config.DLPBlockUninspectableFiles = strict
		dec := dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card")
		req := httptest.NewRequest(http.MethodPost, "https://ai.example.com/chat", bytes.NewReader(packed))
		req.Header.Set("Content-Type", "text/plain")
		hook := installEdgeSWGHTTPEgressDLP(req, config, dec)
		if hook.blocked() != strict || hook.fileUninspectable != strict {
			t.Errorf("strict %v: blocked=%v uninspectable=%v", strict, hook.blocked(), hook.fileUninspectable)
		}
		hook.closeGuard()
		tun := startWebSocketDLPTunnel(t, config, events, dec)
		frame := clientFrame(true, 1, string(packed))
		tun.send(t, frame)
		if strict {
			tun.wantStopped(t, websocketClosePolicyViolation)
		} else {
			waitForWebSocket(t, "the message", func() bool { return bytes.Equal(tun.atOrigin.Bytes(), frame) })
		}
	}
}

// Headers that ask for a WebSocket do not take an upload past the inspection of its body.
func TestAnUploadThatAsksForAWebSocketIsInspected(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		config, _ := newDLPTestConfig(t)
		in := httptest.NewRequest(method, "https://ai.example.com/chat", strings.NewReader("card "+webSocketTestCard))
		in.Header.Set("Content-Type", "text/plain")
		in.Header.Set("Connection", "Upgrade")
		in.Header.Set("Upgrade", "websocket")
		if out := swgEgressForwardHeadersForRequest(in); out.Get("Upgrade") != "" || out.Get("Connection") != "" {
			t.Errorf("%s: sent on as a request for a WebSocket: %v", method, out)
		}
		hook := installEdgeSWGHTTPEgressDLP(in, config, dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card"))
		if !hook.blocked() || hook.websocket {
			t.Errorf("%s: blocked=%v websocket=%v", method, hook.blocked(), hook.websocket)
		}
		hook.closeGuard()
	}
	withBody := httptest.NewRequest(http.MethodGet, "https://ai.example.com/chat", strings.NewReader("x"))
	withBody.Header.Set("Connection", "Upgrade")
	withBody.Header.Set("Upgrade", "websocket")
	if swgHTTPEgressIsWebSocketUpgrade(withBody) {
		t.Error("a GET with a body was taken for the opening of a WebSocket")
	}
}

// Without room to hold it, a compressed upload under Observe is decoded as it passes, to its end.
func TestACompressedUploadIsObservedWithoutRoom(t *testing.T) {
	text := []byte(strings.Repeat("ordinary text ", 80000) + webSocketTestCard)
	noise := make([]byte, 700<<10) // does not compress: the upload itself has no room either
	_, _ = rand.Read(noise)
	long := append([]byte(base64.StdEncoding.EncodeToString(noise)), text...)
	for _, tc := range []struct {
		name, encoding string
		plain, body    []byte
		atLeast        bool
	}{
		{"gzip", "gzip", text, encodeForDLPTest(t, "gzip", text), false},
		{"brotli", "br", text, encodeForDLPTest(t, "br", text), false},
		{"zstd", "zstd", text, encodeForDLPTest(t, "zstd", text), false},
		{"raw deflate", "deflate", text, encodeForDLPTest(t, "raw deflate", text), false},
		{"two codings", "gzip, zstd", text, encodeForDLPTest(t, "zstd", encodeForDLPTest(t, "gzip", text)), false},
		{"an upload that has no room as it came", "gzip", long, encodeForDLPTest(t, "gzip", long), false},
		{"cut short", "gzip", text, func() []byte {
			b := encodeForDLPTest(t, "gzip", append([]byte(webSocketTestCard+" "), long...))
			return b[:len(b)-20]
		}(), true},
	} {
		for _, action := range []string{"observe", "warn"} {
			t.Run(tc.name+", "+action, func(t *testing.T) {
				config, store := newDLPTestConfig(t)
				config.DLPRetentionBudget = tinyDLPRetention(t)
				req := httptest.NewRequest(http.MethodPost, "https://ai.example.com/chat", bytes.NewReader(tc.body))
				req.Header.Set("Content-Type", "text/plain")
				req.Header.Set("Content-Encoding", tc.encoding)
				hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", action, "credit_card"))
				got, err := io.ReadAll(req.Body)
				if hook.blocked() || err != nil || !bytes.Equal(got, tc.body) {
					t.Fatalf("blocked=%v err=%v, %d of %d bytes", hook.blocked(), err, len(got), len(tc.body))
				}
				hook.closeGuard()
				hook.finalizeObserve(context.Background())
				ev := dlpEventByFindingType(store.ListByTenant("tenant-a"), "dlp_match")
				if ev == nil {
					t.Fatal("the detection was not recorded")
				}
				f := ev.Metadata["dlp_findings"].([]dlp.Finding)
				if len(f) != 1 || f[0].Count != 1 || f[0].AtLeast != tc.atLeast || ev.Metadata["dlp_count_basis"] != "different_values" {
					t.Fatalf("recorded %+v", ev.Metadata)
				}
				if used := config.DLPRetentionBudget.Status().UsedBytes; used != 0 {
					t.Fatalf("%d bytes still charged", used)
				}
			})
		}
	}
}

// An upload that broke off while it was decoded says that there may be more, held or not.
func TestAHeldUploadThatIsCutShortSaysAtLeast(t *testing.T) {
	config, store := newDLPTestConfig(t)
	body := encodeForDLPTest(t, "gzip", []byte(webSocketTestCard+strings.Repeat(" text", 2000)))
	req := httptest.NewRequest(http.MethodPost, "https://ai.example.com/chat", bytes.NewReader(body[:len(body)-10]))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Content-Encoding", "gzip")
	hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", "observe", "credit_card"))
	_, _ = io.ReadAll(req.Body)
	hook.closeGuard()
	hook.finalizeObserve(context.Background())
	ev := dlpEventByFindingType(store.ListByTenant("tenant-a"), "dlp_match")
	if ev == nil || !ev.Metadata["dlp_findings"].([]dlp.Finding)[0].AtLeast {
		t.Fatalf("recorded %+v", ev)
	}
}

// The memory of an upload is given back when it has left, not when its answer ends.
func TestAForwardedUploadIsNoLongerCharged(t *testing.T) {
	for _, encoding := range []string{"", "gzip"} {
		for _, how := range []string{"read", "closed"} {
			config, _ := newDLPTestConfig(t)
			body := []byte(strings.Repeat("ordinary text ", 12000))
			if encoding != "" {
				body = encodeForDLPTest(t, encoding, body)
			}
			req := httptest.NewRequest(http.MethodPost, "https://ai.example.com/chat", bytes.NewReader(body))
			req.Header.Set("Content-Type", "text/plain")
			req.Header.Set("Content-Encoding", encoding)
			hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card"))
			used := func() int64 { return config.DLPRetentionBudget.Status().UsedBytes }
			if n := used(); n == 0 || n > int64(2*len(body)+4<<10) {
				t.Errorf("%q: %d bytes charged for %d that wait", encoding, n, len(body))
			}
			if how == "read" {
				_, _ = io.ReadAll(req.Body)
			} else {
				_ = req.Body.Close()
			}
			if used() != 0 {
				t.Errorf("%q, %s: %d bytes still charged", encoding, how, used())
			}
			hook.closeGuard()
		}
	}
}
