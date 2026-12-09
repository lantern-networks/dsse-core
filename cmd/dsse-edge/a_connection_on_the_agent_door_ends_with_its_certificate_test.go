package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/revocation"
)

// The agent-plane door — the one a generated deployment's devices connect to — keeps the record the (T) listener
// keeps: an admitted connection is registered under its identity, closed when the certificate it was made with
// ends, closed by an administrator's block, and forgotten when it closes. See main_agent_door_recovery.go.

type closeCounter struct{ closed atomic.Int32 }

func (c *closeCounter) Close() error { c.closed.Add(1); return nil }

func TestARegisteredConnectionEndsWithItsCertificate(t *testing.T) {
	reg := newTransportConnRegistry()
	ending := &closeCounter{}
	reg.registerUntil("laptop-1", ending, time.Now().Add(150*time.Millisecond))
	gone := &closeCounter{}
	reg.registerUntil("laptop-2", gone, time.Now().Add(150*time.Millisecond))
	reg.unregisterConn(gone) // closed by its own side first: nothing is left to end
	time.Sleep(400 * time.Millisecond)
	if ending.closed.Load() != 1 {
		t.Fatalf("a connection was still open after the certificate it was made with ended (closed=%d)", ending.closed.Load())
	}
	if gone.closed.Load() != 0 {
		t.Fatal("a connection that had already gone was closed again when its certificate ended")
	}
	if n := len(reg.ends); n != 1 {
		// the ended one still holds its spent timer until its Close unregisters it (a real connection does)
		t.Logf("timers left: %d", n)
	}
}

func TestTheEndOfAConnectionIsItsShortestLink(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{NotAfter: now.Add(60 * 24 * time.Hour)}
	caSoon := &x509.Certificate{NotAfter: now.Add(24 * time.Hour)}
	caLate := &x509.Certificate{NotAfter: now.Add(400 * 24 * time.Hour)}
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf, caSoon}, {leaf, caLate}}}
	if got := connectionCertificateEnd(cs); !got.Equal(leaf.NotAfter) {
		t.Fatalf("end=%s want the leaf's %s (the longer chain holds until the leaf ends)", got, leaf.NotAfter)
	}
	cs.VerifiedChains = [][]*x509.Certificate{{leaf, caSoon}}
	if got := connectionCertificateEnd(cs); !got.Equal(caSoon.NotAfter) {
		t.Fatalf("end=%s want the CA's %s (a chain is no stronger than its shortest link)", got, caSoon.NotAfter)
	}
}

func TestTheAgentDoorClosesWhatItAdmittedWhenTheCertificateEndsOrTheDeviceIsBlocked(t *testing.T) {
	ca, caKey, pool := graceTestCA(t)
	issue := func(cn string, notAfter time.Time, server bool) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.DNSNames = []string{"agents.test"}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	serverCert := issue("agents.test", time.Now().Add(time.Hour), true)

	previousPool, previousAdmission, previousConns := edgeClientCAs.Load(), agentDoorAdmission, agentPlaneConns
	previousRecovery, previousEnrol := renewalRecoveryMainPort.Load(), enrolmentTransportPort.Load()
	t.Cleanup(func() {
		edgeClientCAs.Store(previousPool)
		agentDoorAdmission = previousAdmission
		agentPlaneConns = previousConns
		renewalRecoveryMainPort.Store(previousRecovery)
		enrolmentTransportPort.Store(previousEnrol)
	})
	edgeClientCAs.Store(pool)
	agentDoorAdmission = nil
	renewalRecoveryMainPort.Store(nil)
	enrolmentTransportPort.Store(nil)
	reg := newTransportConnRegistry()
	agentPlaneConns = reg

	// The door exactly as serveMainEdgeListener builds it: the handler for the door, the TLS configuration for
	// the door, and the listener for the door.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The tunnel as the steer-mux handler makes it: hijacked, registered as carrying flows, and each flow a
	// transfer that goes on writing to the device until it cannot.
	var transfersEnded, toldTheTunnelEnded atomic.Int32
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		m := edgeplane.NewSteerMux(conn)
		if !reg.carriesFlows(conn, m.EndFlows, m.End) {
			t.Error("the hijacked tunnel was not found in the door's registry")
		}
		m.Run(func(flowID uint32, authority string, vc *edgeplane.MuxVirtualConn) {
			defer vc.Close()
			if authority == "refused:1" {
				return
			}
			if authority == "waits:1" || authority == "stuck:1" {
				// Reads nothing: a request waiting inside the Edge, or an upload whose destination is slow.
				<-vc.Ended()
				toldTheTunnelEnded.Add(1)
				return
			}
			for {
				if _, err := vc.Write([]byte("a transfer under way")); err != nil {
					transfersEnded.Add(1)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	})
	srv := &http.Server{Handler: mainEdgeListenerHandlerForDoor("agent-plane", ok),
		TLSConfig: mainEdgeListenerClientTLSConfig(&tls.Config{Certificates: []tls.Certificate{serverCert},
			MinVersion: tls.VersionTLS12}, "agent-plane")}
	go func() { _ = srv.ServeTLS(wrapAgentPlaneListener(ln, "agent-plane"), "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	// connect opens one kept-alive connection as the holder of cert and proves it carries a request.
	connect := func(t *testing.T, cert tls.Certificate) (*tls.Conn, *bufio.Reader) {
		t.Helper()
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "agents.test",
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c)
		if _, err := io.WriteString(c, "GET /steer HTTP/1.1\r\nHost: agents.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d", resp.StatusCode)
		}
		return c, br
	}
	// closedWithin reports whether the server closed c within d (a read that ends rather than times out).
	closedWithin := func(c *tls.Conn, br *bufio.Reader, d time.Duration) bool {
		_ = c.SetReadDeadline(time.Now().Add(d))
		_, err := br.ReadByte()
		var ne net.Error
		return err != nil && !(errors.As(err, &ne) && ne.Timeout())
	}
	registered := func(id string) int {
		reg.mu.Lock()
		defer reg.mu.Unlock()
		return len(reg.conns[normConnID(id)])
	}

	t.Run("the certificate ends", func(t *testing.T) {
		c, br := connect(t, issue("laptop-ending", time.Now().Add(1500*time.Millisecond), false))
		defer c.Close()
		if registered("laptop-ending") != 1 {
			t.Fatal("the admitted connection was not registered under its identity")
		}
		if closedWithin(c, br, 500*time.Millisecond) {
			t.Fatal("closed before the certificate ended")
		}
		if !closedWithin(c, br, 3*time.Second) {
			t.Fatal("the connection was still carrying requests after the certificate it was made with had ended")
		}
	})

	t.Run("an administrator blocks the device", func(t *testing.T) {
		c, br := connect(t, issue("laptop-blocked", time.Now().Add(time.Hour), false))
		defer c.Close()
		if n := reg.CloseIdentity("laptop-blocked"); n != 1 {
			t.Fatalf("the block closed %d connections, want the 1 the device holds", n)
		}
		if !closedWithin(c, br, 2*time.Second) {
			t.Fatal("a blocked device's open connection went on carrying requests")
		}
	})

	// 2026-12-07 (eighth and ninth reviews): the certificate ends while the tunnel's reader is not reading the
	// socket — one flow's buffer is full — and another flow waits inside the Edge. Closing the socket alone
	// reaches neither; the door ends the tunnel.
	t.Run("the certificate ends under a tunnel whose reader is held by a full buffer", func(t *testing.T) {
		cert := issue("laptop-uploading", time.Now().Add(2*time.Second), false)
		tunnel, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "agents.test",
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		br := bufio.NewReader(tunnel)
		_, _ = io.WriteString(tunnel, "CONNECT /steer-mux HTTP/1.1\r\nHost: agents.test\r\n\r\n")
		if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
			t.Fatalf("tunnel: %v", err)
		}
		frame := func(flow uint32, typ uint8, payload []byte) error {
			var hdr [9]byte
			binary.BigEndian.PutUint32(hdr[0:4], flow)
			hdr[4] = typ
			binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))
			_, err := tunnel.Write(append(hdr[:], payload...))
			return err
		}
		before := toldTheTunnelEnded.Load()
		if frame(1, 0, []byte("stuck:1")) != nil || frame(2, 0, []byte("waits:1")) != nil {
			t.Fatal("open")
		}
		go func() { // far more than a flow's buffer holds
			chunk := make([]byte, 256*1024)
			for i := 0; i < 16; i++ {
				if frame(1, 1, chunk) != nil {
					return
				}
			}
		}()
		deadline := time.Now().Add(5 * time.Second)
		for toldTheTunnelEnded.Load() < before+2 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if got := toldTheTunnelEnded.Load() - before; got != 2 {
			t.Fatalf("%d of 2 flows were told when the certificate ended: what the others are doing for the device goes on", got)
		}
	})

	// 2026-12-07 (review): the block reached the Edges that carry a device's tunnels through the revocation feed
	// or the mesh, and those paths ended nothing. Each path is pressed here against the door's own registry, wired
	// the way main wires it.
	for _, path := range []struct {
		name  string
		block func(o *revocation.AdmissionRevocations, id string)
	}{
		{"the feed from the control plane", func(o *revocation.AdmissionRevocations, id string) {
			o.ReplaceSynced(map[string]string{id: "admin_kill_switch"})
		}},
		{"the mesh from another region", func(o *revocation.AdmissionRevocations, id string) {
			o.RevokeFromMesh(id, "admin_kill_switch")
		}},
		{"the administrator's request on this node", func(o *revocation.AdmissionRevocations, id string) {
			if _, err := o.RevokeCheckedContext(context.Background(), id, "admin_kill_switch"); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run("a block arriving by "+path.name+" ends the transfers and keeps the tunnel", func(t *testing.T) {
			id := "laptop-" + strings.Fields(path.name)[1]
			overlay := revocation.NewAdmissionRevocations()
			overlay.SetOnRevoked(reg.logCloseIdentity)
			cert := issue(id, time.Now().Add(time.Hour), false)
			other, otherReader := connect(t, cert) // a connection that carries no tunnel
			defer other.Close()

			tunnel, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "agents.test",
				Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			if err != nil {
				t.Fatal(err)
			}
			defer tunnel.Close()
			br := bufio.NewReader(tunnel)
			_, _ = io.WriteString(tunnel, "CONNECT /steer-mux HTTP/1.1\r\nHost: agents.test\r\n\r\n")
			if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
				t.Fatalf("tunnel: %v", err)
			}
			frame := func(flow uint32, typ uint8, payload string) {
				var hdr [9]byte
				binary.BigEndian.PutUint32(hdr[0:4], flow)
				hdr[4] = typ
				binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))
				if _, err := tunnel.Write(append(hdr[:], payload...)); err != nil {
					t.Fatal(err)
				}
			}
			// next reads frames until one of typ arrives for flow, within d.
			next := func(flow uint32, typ uint8, d time.Duration) bool {
				_ = tunnel.SetReadDeadline(time.Now().Add(d))
				for {
					var hdr [9]byte
					if _, err := io.ReadFull(br, hdr[:]); err != nil {
						return false
					}
					if _, err := io.CopyN(io.Discard, br, int64(binary.BigEndian.Uint32(hdr[5:9]))); err != nil {
						return false
					}
					if binary.BigEndian.Uint32(hdr[0:4]) == flow && hdr[4] == typ {
						return true
					}
				}
			}
			const open, data, closed = 0, 1, 2
			frame(7, open, "files.example:443")
			if !next(7, data, 2*time.Second) {
				t.Fatal("the transfer never started")
			}
			before := transfersEnded.Load()

			path.block(overlay, id)

			if !next(7, closed, 2*time.Second) {
				t.Fatal("the blocked device's transfer went on: no close for its flow reached the device")
			}
			deadline := time.Now().Add(2 * time.Second)
			for transfersEnded.Load() == before && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if transfersEnded.Load() == before {
				t.Fatal("the Edge's side of the transfer was still writing after the block")
			}
			// The tunnel is kept: the device still has an Edge that answers it (and refuses it).
			frame(9, open, "refused:1")
			if !next(9, closed, 2*time.Second) {
				t.Fatal("the tunnel was closed by the block: to the device that is an outage, not a refusal")
			}
			if registered(id) != 1 {
				t.Fatalf("%d connections left for the blocked device, want the 1 kept tunnel", registered(id))
			}
			if !closedWithin(other, otherReader, 2*time.Second) {
				t.Fatal("the blocked device's other connection was left open")
			}
		})
	}

	t.Run("a connection the device closes is forgotten", func(t *testing.T) {
		c, _ := connect(t, issue("laptop-leaving", time.Now().Add(time.Hour), false))
		_ = c.Close()
		deadline := time.Now().Add(2 * time.Second)
		for registered("laptop-leaving") != 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if n := registered("laptop-leaving"); n != 0 {
			t.Fatalf("a closed connection is still registered (%d): the door would keep every connection it ever admitted", n)
		}
		reg.mu.Lock()
		timers := len(reg.ends)
		reg.mu.Unlock()
		if timers != 0 {
			t.Fatalf("%d end timers left behind by closed connections", timers)
		}
	})
}

// The door's record is only as good as main handing it the registry the admin block uses: a nil one tracks
// nothing, and every test above would still pass against its own registry.
func TestMainGivesTheAgentDoorTheRegistryTheAdminBlockUses(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)
	made := strings.Index(src, "transportConns := newTransportConnRegistry()")
	given := strings.Index(src, "agentPlaneConns = transportConns")
	blocks := strings.Index(src, "TransportConnRegistry:              transportConns")
	served := strings.Index(src, `serveMainEdgeListener(*listen, "agent-plane"`)
	if made < 0 || given < 0 || blocks < 0 || served < 0 {
		t.Fatalf("made=%d given=%d blocks=%d served=%d: the agent door is not given the registry the admin block closes", made, given, blocks, served)
	}
	if !(made < given && given < served) {
		t.Fatal("the agent door is given its registry after it starts serving, or before the registry exists")
	}
}

// A block ends open transfers on every node only while main hands the overlay's become-revoked hook to the
// registry, and the steer-mux handler tells the registry its tunnel carries flows.
func TestABlockIsWiredToEndTransfersOnEveryNode(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)
	if !strings.Contains(src, "livenessRevocations.SetOnRevoked(transportConns.logCloseIdentity)") {
		t.Fatal("main does not give the revocation overlay the registry's teardown: a block that arrives by the feed or the mesh ends nothing")
	}
	made := strings.Index(src, "m := edgeplane.NewSteerMux(clientConn)")
	told := strings.Index(src, "config.TransportConnRegistry.carriesFlows(clientConn, m.EndFlows, m.End)")
	run := strings.Index(src[made:], "m.Run(")
	if made < 0 || told < made || told > made+run {
		t.Fatal("the steer-mux handler does not register its tunnel's flows before it runs: a block would close the tunnel (an outage to the device) instead of ending its flows")
	}
}

// Ending live sessions is for an administrator's block. The overlay's hook now fires on every write, so the
// writers are held to the administrator's route and the two paths that carry its block to other nodes.
func TestOnlyAnAdministratorsBlockWritesARevocation(t *testing.T) {
	allowed := map[string]string{
		"admin_device_admission_routes.go": "the administrator's route and the mesh ingress",
		"revocation_sync.go":               "the feed from the control plane",
	}
	writers := []string{".RevokeCheckedContext(", ".RevokeChecked(", ".Revoke(", ".RevokeFromMesh(",
		".RevokeFromMeshChecked(", ".RevokeFromMeshCheckedContext(", ".ReplaceSynced("}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for n, line := range strings.Split(string(body), "\n") {
			code := line
			if i := strings.Index(code, "//"); i >= 0 {
				code = code[:i]
			}
			if !strings.Contains(code, "Revocations.") && !strings.Contains(code, "overlay.") {
				continue
			}
			for _, w := range writers {
				if strings.Contains(code, w) {
					seen++
					if _, ok := allowed[name]; !ok {
						t.Errorf("%s:%d writes a device revocation (%s). Every write now ends the device's open "+
							"sessions on every node; only an administrator's block may. A signal no person "+
							"authored must not go through this overlay.", name, n+1, strings.TrimSpace(line))
					}
				}
			}
		}
	}
	if seen < 3 {
		t.Fatalf("found %d writers; the scan no longer sees the route, the mesh ingress and the feed", seen)
	}
}

// What a flow holds for the device — a wait, an upstream connection, the relay — runs under a context the block
// ends, so a flow ended by a block does not go on upstream.
func TestAFlowsWorkEndsWhenABlockEndsTheFlow(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)
	run := strings.Index(src, "m.Run(func(flowID uint32, authority string, vc *edgeplane.MuxVirtualConn) {")
	if run < 0 {
		t.Fatal("the steer-mux handler was not found")
	}
	head := src[run : run+1600]
	ended := strings.Index(head, "case <-vc.Ended():\n\t\t\t\t\tflowDone()")
	shadow := strings.Index(head, "r := muxRequest.WithContext(edgeplane.WithFlowEnded(flowCtx, vc.Ended()))")
	if ended < 0 || shadow < 0 {
		t.Fatal("a flow's work is not tied to the flow being ended: after a block, its upstream connection and its waits go on")
	}
	if strings.Contains(src[run+shadow:run+60000], "muxRequest.Context()") {
		t.Fatal("part of the flow's work still runs under the tunnel's context, which a block does not end")
	}
}

// The block's end has to be handed over at each step from the tunnel to the request leaving for its destination.
func TestABlockIsCarriedToTheDecryptedRequest(t *testing.T) {
	read := func(path string) string {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	if !strings.Contains(read("main.go"), "r := muxRequest.WithContext(edgeplane.WithFlowEnded(flowCtx, vc.Ended()))") {
		t.Fatal("the steer-mux handler does not put the flow's end in the context its flows are opened under")
	}
	engine := read("../../edgeplane/network_extension_tls_interception.go")
	if !strings.Contains(engine, "route.Ended = FlowEndedFromContext(ctx)") {
		t.Fatal("the interception engine does not take the flow's end from the context")
	}
	if !strings.Contains(engine, "cutOffFromTheRequestButNotFromABlock(req.Context(), route.Ended)") ||
		strings.Contains(engine, "context.WithoutCancel(req.Context())") {
		t.Fatal("a decrypted request is forwarded cut off from the block as well as from the request")
	}
	egress := read("swg_http_egress.go")
	check := strings.Index(egress, "if cause := r.Context().Err(); cause != nil {")
	send := strings.Index(egress, "resp, err := upstreamClient.Do(rewritten)")
	wait := strings.Index(egress, "appendEdgeSWGHTTPEgressInspectionEvent(r.Context()")
	if check < 0 || send < 0 || wait < 0 || !(wait < check && check < send) {
		t.Fatal("the egress handler does not ask, after its waits and before sending, whether the flow was ended")
	}
}
