package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
)

// A device's application reads a download more slowly than its server sends it. CONNECT /steer-mux on the production
// server, a real destination behind it, and a device that takes one window at a time: the Edge holds to what the device
// said it takes, and the whole download arrives. A device that did not ask gets neither the header nor the wait.
func TestADownloadReadSlowlyArrivesWhole(t *testing.T) {
	const size = 6 << 20
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(i ^ i>>8 ^ i>>16)
	}
	for _, asks := range []bool{true, false} {
		t.Run("asks "+strconv.FormatBool(asks), func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = c.Write(want)
			}()
			_, portString, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(portString)
			tenant, device := "slow-reader-test", "slow-reader-device"
			bundle := model.PolicyBundle{TenantID: tenant}
			policies := []model.Policy{{ID: "allow", TenantID: tenant, Status: "active", Priority: 1,
				Conditions: map[string]any{"destination_port": port}, Action: model.PolicyAction{Decision: "allow"}}}
			devices := devicestore.NewStore()
			if _, err := devices.Register(model.Device{ID: device, TenantID: tenant, DeviceTrustLevel: "managed"}, bundle, time.Now()); err != nil {
				t.Fatal(err)
			}
			writer, err := logs.NewWriter(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			handler := newServerWithConfig(serverConfig{Writer: writer, PolicyStore: policy.NewStore(policies), DeviceStore: devices,
				Evaluator: decision.Evaluator{PolicyBundle: bundle, Policies: policies}})
			req := httptest.NewRequest(http.MethodConnect, "/steer-mux", nil)
			cert := leafWithCN(t, device)
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
			if asks {
				req.Header.Set(edgeplane.SteerMuxFlowControlHeader, edgeplane.SteerMuxFlowControlVersion)
			}
			w := newHijackableCONNECTResponseWriter()
			defer w.close()
			go handler.ServeHTTP(w, req)
			_ = w.clientConn.SetDeadline(time.Now().Add(20 * time.Second))
			r := bufio.NewReader(w.clientConn)
			response, err := http.ReadResponse(r, req)
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT: %v %v", response, err)
			}
			if agreed := response.Header.Get(edgeplane.SteerMuxFlowControlHeader) == edgeplane.SteerMuxFlowControlVersion; agreed != asks {
				t.Fatalf("the Edge answered %v to a device that asks %v", agreed, asks)
			}
			if err := authTestFrame(w.clientConn, 1, 0, []byte(ln.Addr().String())); err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			credit := 1 << 20
			for got.Len() < size {
				if asks && credit == 0 {
					// The application is not reading: nothing may arrive, whatever the destination still has to send.
					_ = w.clientConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
					if b, err := r.ReadByte(); err == nil {
						t.Fatalf("a frame (first byte %d) arrived past the window after %d bytes", b, got.Len())
					}
					_ = w.clientConn.SetReadDeadline(time.Now().Add(20 * time.Second))
					credit = 1 << 20
					if err := authTestFrame(w.clientConn, 1, 7, binary.BigEndian.AppendUint32(nil, uint32(credit))); err != nil {
						t.Fatal(err)
					}
				}
				var h [9]byte
				if _, err := io.ReadFull(r, h[:]); err != nil {
					t.Fatalf("after %d of %d bytes: %v", got.Len(), size, err)
				}
				n := int(binary.BigEndian.Uint32(h[5:]))
				if h[4] == 2 {
					t.Fatalf("the flow was closed after %d of %d bytes", got.Len(), size)
				}
				if h[4] != 1 {
					_, _ = io.CopyN(io.Discard, r, int64(n))
					continue
				}
				if _, err := io.CopyN(&got, r, int64(n)); err != nil {
					t.Fatal(err)
				}
				credit -= n
				if asks && credit < 0 {
					t.Fatalf("%d bytes more than the device takes", -credit)
				}
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatal("what arrived is not what was sent")
			}
		})
	}
}
