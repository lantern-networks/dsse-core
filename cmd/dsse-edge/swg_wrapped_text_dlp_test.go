package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/lantern-networks/dsse-core/dlp"
)

func protobufForDLPTest(text string) []byte {
	field := func(n byte, v []byte) []byte {
		return append(binary.AppendUvarint([]byte{n<<3 | 2}, uint64(len(v))), v...)
	}
	return append(field(1, []byte("ea63c0de")), field(4, append([]byte{8, 7}, field(2, []byte(text))...))...)
}

// Web applications send what a person typed as protobuf, in Connect frames, or as base64 in a form field.
func TestDLPInspectsTextInsideAnUploadsWrapping(t *testing.T) {
	const secret, ordinary = "Carte 4242 4242 4242 4242 débitée", "Comment résumer un procès-verbal ?"
	wrap := map[string]func(string) []byte{
		"application/proto": protobufForDLPTest,
		"application/connect+proto": func(s string) []byte {
			m := protobufForDLPTest(s)
			return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(m))), m...)
		},
		"application/x-www-form-urlencoded;charset=UTF-8": func(s string) []byte {
			return []byte("count=1&req0___data__=" + url.QueryEscape(base64.URLEncoding.EncodeToString(protobufForDLPTest(s))))
		},
		"text/plain;charset=UTF-8": func(s string) []byte { return []byte(url.QueryEscape("x") + s) },
	}
	for contentType, body := range wrap {
		for _, action := range []string{"observe", "block"} {
			for _, text := range []string{secret, ordinary} {
				config, store := newDLPTestConfig(t)
				sent := body(text)
				req := httptest.NewRequest(http.MethodPost, "https://ai.example.test/send", bytes.NewReader(sent))
				req.Header.Set("Content-Type", contentType)
				hook := installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", action, "credit_card"))
				forwarded, err := io.ReadAll(req.Body)
				stopped := action == "block" && text == secret
				if hook.blocked() != stopped || errors.Is(err, dlp.ErrBlocked) != stopped {
					t.Fatalf("%s %s %q: blocked=%v err=%v", contentType, action, text, hook.blocked(), err)
				}
				if stopped {
					if len(forwarded) != 0 {
						t.Fatalf("%s: %d bytes left before the stop", contentType, len(forwarded))
					}
					hook.respondBlocked(httptest.NewRecorder(), req)
				} else if !bytes.Equal(forwarded, sent) {
					t.Fatalf("%s: the upload was changed", contentType)
				}
				hook.finalizeObserve(context.Background())
				if found := dlpEventByFindingType(store.ListByTenant("tenant-a"), "dlp_match") != nil; found != (text == secret) {
					t.Fatalf("%s %s %q: recorded=%v", contentType, action, text, found)
				}
			}
		}
	}
}

func TestDLPDoesNotCompleteAnUploadTheClientBrokeOff(t *testing.T) {
	config, _ := newDLPTestConfig(t)
	broken := errors.New("the client went away")
	req := httptest.NewRequest(http.MethodPost, "https://ai.example.test/send", io.MultiReader(strings.NewReader("half of"), iotest.ErrReader(broken)))
	req.Header.Set("Content-Type", "text/plain")
	req.ContentLength = 100
	installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card"))
	if got, err := io.ReadAll(req.Body); string(got) != "half of" || !errors.Is(err, broken) {
		t.Fatalf("got %q, %v", got, err)
	}
}

// An exchange may answer while the client is still sending, so a body of unknown length must not be waited for.
func TestDLPDoesNotWaitForAnUploadOfUnknownLength(t *testing.T) {
	config, _ := newDLPTestConfig(t)
	client, body := io.Pipe()
	defer body.Close()
	req := httptest.NewRequest(http.MethodPost, "https://ai.example.test/send", client)
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = -1
	installed := make(chan struct{})
	go func() {
		installEdgeSWGHTTPEgressDLP(req, config, dlpDecWithInspect("d", "tenant-a", "", "block", "credit_card"))
		close(installed)
	}()
	select {
	case <-installed:
	case <-time.After(5 * time.Second):
		t.Fatal("waited for the end of an upload that has none")
	}
}

func TestWebSocketDLPInspectsAProtobufMessage(t *testing.T) {
	config, events := newDLPTestConfig(t)
	tun := startWebSocketDLPTunnel(t, config, events, dlpDecWithInspect("d", "tenant-a", "app", "block", "credit_card"))
	ordinary := clientFrame(true, 2, string(protobufForDLPTest("Un résumé, s'il vous plaît")))
	tun.send(t, ordinary)
	waitForWebSocket(t, "the ordinary message", func() bool { return bytes.Equal(tun.atOrigin.Bytes(), ordinary) })
	tun.send(t, clientFrame(true, 2, string(protobufForDLPTest("Carte 4242 4242 4242 4242"))))
	tun.wantStopped(t, websocketClosePolicyViolation)
	if !bytes.Equal(tun.atOrigin.Bytes(), ordinary) {
		t.Fatal("part of the stopped message reached the destination")
	}
	if len(tun.matches()) != 1 {
		t.Fatalf("recorded %d findings, want 1", len(tun.matches()))
	}
}
