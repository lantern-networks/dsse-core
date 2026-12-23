package edgeplane

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// openInterceptedHTTP1 opens a real intercepted HTTP/1.1 connection whose requests reach handler.
func openInterceptedHTTP1(t *testing.T, handler http.HandlerFunc) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	interception, err := NewNetworkExtensionLabTLSInterception([]string{"upload.example.com"}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	interception.SetHTTPHandler(handler)
	conn, err := interception.OpenTCPConnection(context.Background(), NetworkExtensionRuntimeCopyTCPRoute{Host: "upload.example.com", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(interception.rootCert)
	client := tls.Client(conn.(net.Conn), &tls.Config{ServerName: "upload.example.com", RootCAs: roots, NextProtos: []string{"http/1.1"}, Time: func() time.Time { return now }})
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	return client, bufio.NewReader(client)
}

const uploadThatAsksFirst = "POST /in HTTP/1.1\r\nHost: upload.example.com\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"

// The client sends its headers and waits. The Edge tells it to go on, the handler gets the body without the hop's
// Expect header, and the connection carries the next request.
func TestAnUploadThatAsksFirstIsToldToGoOn(t *testing.T) {
	type seen struct{ body, expect string }
	got := make(chan seen, 2)
	client, reader := openInterceptedHTTP1(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{string(b), r.Header.Get("Expect")}
		_, _ = io.WriteString(w, "stored")
	})
	for i := 0; i < 2; i++ {
		if _, err := io.WriteString(client, uploadThatAsksFirst); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadString('\n')
		if err != nil || line != "HTTP/1.1 100 Continue\r\n" {
			t.Fatalf("round %d: the waiting client read %q, %v", i, line, err)
		}
		if blank, _ := reader.ReadString('\n'); blank != "\r\n" {
			t.Fatalf("interim response is not terminated: %q", blank)
		}
		if _, err := io.WriteString(client, "hello"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != "stored" || resp.Close {
			t.Fatalf("round %d: %d %q close=%v", i, resp.StatusCode, body, resp.Close)
		}
		if s := <-got; s.body != "hello" || s.expect != "" {
			t.Fatalf("round %d: the handler saw %+v", i, s)
		}
	}
}

// A request answered without reading its body is never told to go on, and the response says the connection ends:
// the client may or may not send the body now, so the next bytes cannot be read as a request.
func TestAnUploadRefusedBeforeItsBodyIsNotAskedFor(t *testing.T) {
	for _, streamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("streamed=%v", streamed), func(t *testing.T) {
			late := make(chan error, 1)
			client, reader := openInterceptedHTTP1(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, "refused")
				if streamed {
					w.(http.Flusher).Flush()
					_, err := r.Body.Read(make([]byte, 1))
					late <- err
				}
			})
			if _, err := io.WriteString(client, uploadThatAsksFirst); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusForbidden || string(body) != "refused" || !resp.Close {
				t.Fatalf("%d %q close=%v", resp.StatusCode, body, resp.Close)
			}
			if streamed {
				if err := <-late; err == nil {
					t.Fatal("a body nobody asked for was read after the response began")
				}
			}
			if rest, err := io.ReadAll(reader); len(rest) != 0 || err != nil {
				t.Fatalf("the connection was not ended with the refusal: %q %v", rest, err)
			}
		})
	}
}

func TestOnlyAWaitingClientIsAnswered(t *testing.T) {
	for name, req := range map[string]string{
		"no expect": "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx",
		"no body":   "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n",
		"http/1.0":  "POST / HTTP/1.0\r\nHost: a\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\nx",
	} {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(req)))
		if err != nil {
			t.Fatal(err)
		}
		if takeExpectContinue(io.Discard, r) != nil || r.Header.Get("Expect") != "" {
			t.Fatalf("%s: treated as waiting, or Expect left on the request", name)
		}
	}
}
