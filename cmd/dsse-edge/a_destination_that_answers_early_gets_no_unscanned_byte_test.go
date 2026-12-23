package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

const earlyAnswerSecret = `{"my_number":"123456789018"}`

func earlyAnswerUpload(t *testing.T, action string) (*edgeSWGHTTPEgressDLPHook, *http.Request, *io.PipeWriter, func() []string) {
	t.Helper()
	config, store := newDLPTestConfig(t)
	source, client := io.Pipe()
	req := httptest.NewRequest(http.MethodPost, "https://upload.example.com/", source)
	req.Header.Set("Content-Type", "application/json")
	hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "app", action, "my_number"))
	return hook, req, client, func() []string {
		var actions []string
		for _, e := range store.ListByTenant("tenant-a") {
			if e.FindingType != nil && *e.FindingType == "dlp_match" {
				actions = append(actions, e.Metadata["dlp_action"].(string))
			}
		}
		return actions
	}
}

// The destination answered, the handler took the findings, and the client's body arrives only now. The transport
// is still reading: it must get nothing, because nothing after this point is recorded.
func TestNoByteIsForwardedOnceTheFindingsAreTaken(t *testing.T) {
	for _, action := range []string{"observe", "warn"} {
		t.Run(action, func(t *testing.T) {
			hook, req, client, recorded := earlyAnswerUpload(t, action)
			type read struct {
				sent string
				err  error
			}
			forwarded := make(chan read, 1)
			go func() {
				b, err := io.ReadAll(req.Body)
				forwarded <- read{string(b), err}
			}()
			hook.finalizeObserve(context.Background()) // must not wait for the client either
			go func() { _, _ = io.WriteString(client, earlyAnswerSecret); _ = client.Close() }()
			if got := <-forwarded; got.sent != "" || got.err == nil {
				t.Fatalf("%d bytes left after the findings were taken (err=%v)", len(got.sent), got.err)
			}
			if n := recorded(); len(n) != 0 {
				t.Fatalf("a finding was recorded for bytes that never left: %v", n)
			}
		})
	}
}

// What did leave before the early answer is recorded.
func TestWhatLeftBeforeAnEarlyAnswerIsRecorded(t *testing.T) {
	hook, req, client, recorded := earlyAnswerUpload(t, "warn")
	go func() { _, _ = io.WriteString(client, earlyAnswerSecret) }()
	if _, err := io.ReadFull(req.Body, make([]byte, len(earlyAnswerSecret))); err != nil {
		t.Fatal(err)
	}
	hook.finalizeObserve(context.Background())
	if got := recorded(); len(got) != 1 || got[0] != "warn" {
		t.Fatalf("recorded %v", got)
	}
}

// Block, with the destination's answer already on its way to the client: the guard stops the upload, and the stop
// is recorded although our own refusal page can no longer be sent.
func TestABlockAfterAnEarlyAnswerIsRecordedOnce(t *testing.T) {
	hook, req, client, recorded := earlyAnswerUpload(t, "block")
	go func() { _, _ = io.WriteString(client, earlyAnswerSecret); _ = client.Close() }()
	sent, err := io.ReadAll(req.Body)
	if err == nil || len(sent) >= len(earlyAnswerSecret) {
		t.Fatalf("the guard did not stop the upload: %q %v", sent, err)
	}
	hook.closeGuard()
	hook.finalizeObserve(context.Background())
	if got := recorded(); len(got) != 1 || got[0] != "block" {
		t.Fatalf("recorded %v", got)
	}
	answered, request, client2, recorded2 := earlyAnswerUpload(t, "block")
	go func() { _, _ = io.WriteString(client2, earlyAnswerSecret); _ = client2.Close() }()
	_, _ = io.ReadAll(request.Body)
	answered.respondBlocked(httptest.NewRecorder(), request)
	answered.finalizeObserve(context.Background())
	if got := recorded2(); len(got) != 1 {
		t.Fatalf("one stop recorded %d times", len(got))
	}
}

func TestExpectIsNotPassedToTheDestination(t *testing.T) {
	if got := swgEgressForwardHeaders(http.Header{"Expect": {"100-continue"}, "Accept": {"*/*"}}); got.Get("Expect") != "" || got.Get("Accept") == "" {
		t.Fatalf("forwarded headers: %v", got)
	}
}
