package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
)

// A download that the browser pauses for longer than the idle bound goes on when it is resumed, on the path a browser
// takes: CONNECT /steer-mux on the production server, a web port, and inspection. Over HTTP/1.1 the browser stops reading
// the connection; over HTTP/2 it stops one stream and goes on reading, so nothing of the pause is to be seen on the flow.
// A connection that has nothing left to send is closed by the same bound.
//
// The bound is read when the process starts, so the test runs itself again with a short one.
func TestADownloadPausedByTheBrowserIsKept(t *testing.T) {
	const child = "DSSE_TEST_PAUSED_DOWNLOAD"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestADownloadPausedByTheBrowserIsKept$", "-test.v", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), child+"=1", "DSSE_NE_TUNNEL_IDLE_TIMEOUT_SECONDS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	const size = 12 << 20
	// What the browser takes of one HTTP/2 stream before it reads any of it, and a last piece small enough for the
	// server to keep until the handler has returned.
	const tail = 4<<20 + 1<<10
	engine, pool := refusalTestEngine(t)
	tenant, device := "paused-download-test", "paused-download-device"
	bundle := model.PolicyBundle{TenantID: tenant}
	policies := []model.Policy{{ID: "allow", TenantID: tenant, Status: "active", Priority: 1,
		Conditions: map[string]any{"destination_port": 443}, Action: model.PolicyAction{Decision: "allow"}}}
	devices := devicestore.NewStore()
	if _, err := devices.Register(model.Device{ID: device, TenantID: tenant, DeviceTrustLevel: "managed"}, bundle, time.Now()); err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := newServerWithConfig(serverConfig{Writer: writer, PolicyStore: policy.NewStore(policies), DeviceStore: devices,
		NetworkExtensionLabTLS: engine, Evaluator: decision.Evaluator{PolicyBundle: bundle, Policies: policies}})
	engine.SetHTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := size
		if strings.HasSuffix(r.Header.Get(edgeplane.EdgeSWGHTTPEgressTargetURLHeader), "/small") {
			n = 1000
		}
		if strings.HasSuffix(r.Header.Get(edgeplane.EdgeSWGHTTPEgressTargetURLHeader), "/tail") {
			n = tail
			w.Header().Set("Content-Length", strconv.Itoa(tail))
		}
		piece := make([]byte, 32<<10)
		for at := 0; at < n; {
			p := piece[:min(len(piece), n-at)]
			for i := range p {
				p[i] = pausedDownloadByte(at + i)
			}
			if _, err := w.Write(p); err != nil {
				return
			}
			at += len(p)
		}
	}))
	for _, protocol := range []string{"http/1.1", "h2"} {
		for _, path := range []string{"/large", "/small", "/tail"} {
			t.Run(protocol+path, func(t *testing.T) {
				t.Parallel()
				conn := openSteeredConn(t, server, device, "site.example.test:443")
				client := tls.Client(conn, &tls.Config{ServerName: "site.example.test", RootCAs: pool, NextProtos: []string{protocol}})
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				if err := client.HandshakeContext(ctx); err != nil {
					t.Fatal(err)
				}
				if got := client.ConnectionState().NegotiatedProtocol; got != protocol {
					t.Fatalf("negotiated %q", got)
				}
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://site.example.test"+path, nil)
				var response *http.Response
				if protocol == "h2" {
					cc, err := (&http2.Transport{}).NewClientConn(client)
					if err != nil {
						t.Fatal(err)
					}
					response, err = cc.RoundTrip(req)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					if err := req.Write(client); err != nil {
						t.Fatal(err)
					}
					if response, err = http.ReadResponse(bufio.NewReader(client), req); err != nil {
						t.Fatal(err)
					}
				}
				read := func(from, to int) {
					b := make([]byte, to-from)
					if n, err := io.ReadFull(response.Body, b); err != nil {
						t.Fatalf("the download ended after %d of %d bytes: %v", from+n, size, err)
					}
					for i := range b {
						if b[i] != pausedDownloadByte(from+i) {
							t.Fatalf("byte %d is not what was sent", from+i)
						}
					}
				}
				if path == "/small" {
					read(0, 1000)
					select {
					case <-conn.closed:
					case <-time.After(5 * time.Second):
						t.Fatal("a connection with nothing to send was not closed by the idle bound")
					}
					return
				}
				if path == "/tail" {
					time.Sleep(4 * time.Second)
					read(0, tail)
					return
				}
				read(0, 100_000)
				time.Sleep(4 * time.Second)
				read(100_000, size)
			})
		}
	}
}

func pausedDownloadByte(i int) byte { return byte(i ^ i>>8 ^ i>>16) }

// steeredConn is one flow of a steer mux seen from the device: what arrives is granted again as it is read.
type steeredConn struct {
	net.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	cond    *sync.Cond
	waiting []byte
	over    bool
	closed  chan struct{}
}

func openSteeredConn(t *testing.T, server http.Handler, device, authority string) *steeredConn {
	t.Helper()
	req := httptest.NewRequest(http.MethodConnect, "/steer-mux", nil)
	cert := leafWithCN(t, device)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	req.Header.Set(edgeplane.SteerMuxFlowControlHeader, edgeplane.SteerMuxFlowControlVersion)
	w := newHijackableCONNECTResponseWriter()
	t.Cleanup(w.close)
	go server.ServeHTTP(w, req)
	r := bufio.NewReader(w.clientConn)
	response, err := http.ReadResponse(r, req)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", response, err)
	}
	c := &steeredConn{Conn: w.clientConn, closed: make(chan struct{})}
	c.cond = sync.NewCond(&c.mu)
	if err := c.frame(0, []byte(authority)); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer func() {
			c.mu.Lock()
			c.over = true
			c.cond.Broadcast()
			c.mu.Unlock()
			close(c.closed)
		}()
		for {
			var h [9]byte
			if _, err := io.ReadFull(r, h[:]); err != nil {
				return
			}
			p := make([]byte, binary.BigEndian.Uint32(h[5:]))
			if _, err := io.ReadFull(r, p); err != nil || h[4] == 2 {
				return
			}
			if h[4] == 1 {
				c.mu.Lock()
				c.waiting = append(c.waiting, p...)
				c.cond.Broadcast()
				c.mu.Unlock()
			}
		}
	}()
	return c
}

func (c *steeredConn) frame(typ byte, p []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return authTestFrame(c.Conn, 1, typ, p)
}

func (c *steeredConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	for len(c.waiting) == 0 && !c.over {
		c.cond.Wait()
	}
	n := copy(p, c.waiting)
	c.waiting = c.waiting[n:]
	c.mu.Unlock()
	if n == 0 {
		return 0, io.EOF
	}
	if err := c.frame(7, binary.BigEndian.AppendUint32(nil, uint32(n))); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		return n, err
	}
	return n, nil
}

func (c *steeredConn) Write(p []byte) (int, error)      { return len(p), c.frame(1, p) }
func (c *steeredConn) Close() error                     { return c.frame(2, nil) }
func (c *steeredConn) SetDeadline(time.Time) error      { return nil }
func (c *steeredConn) SetReadDeadline(time.Time) error  { return nil }
func (c *steeredConn) SetWriteDeadline(time.Time) error { return nil }
