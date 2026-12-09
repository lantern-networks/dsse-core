package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// transportConnRegistry tracks LIVE (T) connections by their admitted transport identity so a revocation can
// ACTIVELY close established sessions — not merely reject new handshakes. Per-handshake admission
// (secure_transport.go VerifyConnection) already denies a revoked identity's NEW connections within one
// revocation-sync interval (~2s), but an already-established long-lived (T) tunnel is not re-handshaked and so
// would otherwise persist until the client's region-failover tears it down. Wiring
// AdmissionRevocations.SetOnRevoked -> CloseIdentity closes those established tunnels in ~2s too.
//
// Connections self-register LAZILY once their TLS handshake completes (only ADMITTED identities get that far;
// VerifyConnection rejects the rest before any data plane), and unregister on Close.
// revocableConn is the minimal contract the registry needs from a tracked connection (so the map logic is
// unit-testable with a fake). *trackedTransportConn satisfies it.
type revocableConn interface{ Close() error }

// normConnID normalizes a transport identity the SAME way admission does (revocation.normalizeIdentity is
// lower+trim), so the registry keys match the lowercased ids that CloseIdentity/onRevoked look up. Without this
// a non-lowercase cert CN (e.g. a Windows hostname DESKTOP-01) would register under a raw key and CloseIdentity
// would miss it — silently defeating active session revocation for that device.
func normConnID(id string) string { return strings.ToLower(strings.TrimSpace(id)) }

type transportConnRegistry struct {
	mu    sync.Mutex
	conns map[string]map[revocableConn]struct{}
	// ids is the reverse index (conn -> identity) so a connection can unregister ITSELF on Close without
	// knowing its identity. Needed because the tracked connection is now the RAW conn, which is handed to the
	// TLS layer before any identity exists (see wrap).
	ids map[revocableConn]string
	// revoked, when wired, reports whether an identity is currently revoked. Used to close a connection that
	// registered just AFTER a CloseIdentity sweep already ran (the register-after-sweep TOCTOU).
	revoked func(id string) (string, bool)
	// ends closes each connection when the certificate it was made with ends. See registerUntil.
	ends map[revocableConn]*time.Timer
	// flows holds, for a connection that carries multiplexed flows, the function that ends those flows and
	// keeps the connection. See carriesFlows and CloseIdentity.
	flows map[revocableConn]func() int
	// tunnels holds, for the same connections, the function that ends the tunnel itself. Called when the
	// connection is closed from this side (trackedRawConn.Close) — see carriesFlows.
	tunnels map[revocableConn]func()
}

func newTransportConnRegistry() *transportConnRegistry {
	return &transportConnRegistry{
		conns:   map[string]map[revocableConn]struct{}{},
		ids:     map[revocableConn]string{},
		ends:    map[revocableConn]*time.Timer{},
		flows:   map[revocableConn]func() int{},
		tunnels: map[revocableConn]func(){},
	}
}

// setRevokedCheck wires the current-revocation-state probe (edge: AdmissionRevocations.IsRevoked).
func (r *transportConnRegistry) setRevokedCheck(fn func(id string) (string, bool)) {
	if r != nil {
		r.revoked = fn
	}
}

func (r *transportConnRegistry) register(id string, c revocableConn) {
	if r == nil || c == nil {
		return
	}
	id = normConnID(id)
	if id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	set := r.conns[id]
	if set == nil {
		set = map[revocableConn]struct{}{}
		r.conns[id] = set
	}
	set[c] = struct{}{}
	if r.ids == nil {
		r.ids = map[revocableConn]string{}
	}
	r.ids[c] = id
}

// unregisterConn removes c without the caller knowing its identity — the Close path of a tracked RAW conn,
// which is created before the TLS handshake assigns any identity. A no-op for a never-registered conn (a
// handshake that was rejected at admission never reaches register).
func (r *transportConnRegistry) unregisterConn(c revocableConn) {
	if r == nil || c == nil {
		return
	}
	r.mu.Lock()
	id, ok := r.ids[c]
	r.mu.Unlock()
	if !ok {
		return
	}
	r.unregister(id, c)
}

func (r *transportConnRegistry) unregister(id string, c revocableConn) {
	if r == nil || c == nil {
		return
	}
	id = normConnID(id)
	if id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if set := r.conns[id]; set != nil {
		delete(set, c)
		if len(set) == 0 {
			delete(r.conns, id)
		}
	}
	delete(r.ids, c)
	if t := r.ends[c]; t != nil {
		t.Stop()
		delete(r.ends, c)
	}
	delete(r.flows, c)
	delete(r.tunnels, c)
}

// endTunnelOf takes and returns the tunnel-ending function recorded for c, once.
func (r *transportConnRegistry) endTunnelOf(c revocableConn) func() {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	end := r.tunnels[c]
	delete(r.tunnels, c)
	return end
}

// carriesFlows says that conn — a connection this registry tracks, or one layered over it (the TLS connection
// a handler hijacked) — carries multiplexed flows, and that end ends them while keeping the connection. It
// reports whether conn was found: a connection that was never registered (no client certificate) is not
// tracked, and nothing is recorded for it.
//
// endTunnel ends the tunnel as a whole and is called when this side closes the connection — the certificate it was
// made with ended, most of all. Closing the socket does not by itself reach what the tunnel is doing: its reader
// may be waiting on a full buffer rather than on the socket, and requests already decrypted go on (edgeplane,
// steerMux.End).
func (r *transportConnRegistry) carriesFlows(conn net.Conn, end func() int, endTunnel func()) bool {
	if r == nil || conn == nil || end == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := conn; c != nil; {
		if _, tracked := r.ids[c]; tracked {
			if r.flows == nil {
				r.flows = map[revocableConn]func() int{}
			}
			r.flows[c] = end
			if endTunnel != nil {
				if r.tunnels == nil {
					r.tunnels = map[revocableConn]func(){}
				}
				r.tunnels[c] = endTunnel
			}
			return true
		}
		under, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			return false
		}
		c = under.NetConn()
	}
	return false
}

// registerUntil registers c under id and closes it when ends passes. A zero ends registers without an end.
//
// ★★★ A CONNECTION OUTLIVED THE CERTIFICATE IT WAS MADE WITH, BY FIFTY MINUTES AND COUNTING (2026-12-06,
// measured on a Windows device in the lab). The device's certificate expired; region-b refused every new
// connection with "expired certificate", and region-a went on carrying the device's traffic — inspected,
// heartbeats "healthy" — on six connections it had opened before the expiry, until the lab was torn down. A
// certificate is checked when a connection is made, and a device that steers all day never lets its
// connections go idle, so an end the handshake enforces is an end a busy device never meets. Whatever a
// certificate's end is for — a device that can no longer renew, an organization that is gone, a key that
// should not be trusted past a date — it stopped applying to the connections that were already open.
//
// So a connection is given the end of what authenticated it, the same rule as an Edge's own connections to
// the control plane (a_connection_ends_with_the_certificate_it_presented.go). The device loses nothing it is
// entitled to: it renews at two thirds of the certificate's life and presents the renewed certificate on every
// connection it makes, so when an old connection is closed here it reconnects with the one it holds now.
func (r *transportConnRegistry) registerUntil(id string, c revocableConn, ends time.Time) {
	if r == nil || c == nil {
		return
	}
	r.register(id, c)
	if ends.IsZero() {
		return
	}
	opened := time.Now()
	wait := time.Until(ends)
	if wait < 0 {
		wait = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	who, registered := r.ids[c]
	if !registered {
		return // no usable identity: register kept nothing, so there is nothing to end
	}
	if r.ends == nil {
		r.ends = map[revocableConn]*time.Timer{}
	}
	if previous := r.ends[c]; previous != nil {
		previous.Stop()
	}
	r.ends[c] = time.AfterFunc(wait, func() {
		log.Printf("transport_session_certificate_ended identity=%q not_after=%s open_for=%s (the certificate this "+
			"connection was made with has ended; the connection is closed and the device reconnects with the "+
			"certificate it holds now)", who, ends.UTC().Format(time.RFC3339), time.Since(opened).Round(time.Second))
		_ = c.Close()
	})
}

// connectionCertificateEnd is when the certificate that authenticated cs stops authenticating anything: the
// latest end among its verified chains, each chain ending with the first of its certificates to expire (a
// chain is no stronger than its shortest link). The leaf's own end when no chain was built; zero when the peer
// presented nothing.
func connectionCertificateEnd(cs tls.ConnectionState) time.Time {
	var end time.Time
	for _, chain := range cs.VerifiedChains {
		var chainEnd time.Time
		for _, c := range chain {
			if c != nil && (chainEnd.IsZero() || c.NotAfter.Before(chainEnd)) {
				chainEnd = c.NotAfter
			}
		}
		if chainEnd.After(end) {
			end = chainEnd
		}
	}
	if end.IsZero() && len(cs.PeerCertificates) > 0 && cs.PeerCertificates[0] != nil {
		end = cs.PeerCertificates[0].NotAfter
	}
	return end
}

// trackAdmittedConnection records an admitted connection under the identity its certificate names — so an
// administrator's block closes it, not only the connections after it — and closes it when that certificate
// ends. It runs after admission, in the handshake, with raw the connection the registry's listener handed the
// TLS layer. The error refuses the handshake: the identity was blocked between admission and registration.
func trackAdmittedConnection(reg *transportConnRegistry, raw net.Conn, cs tls.ConnectionState) error {
	if reg == nil || raw == nil || len(cs.PeerCertificates) == 0 {
		return nil
	}
	id := transportIdentityFromLeaf(cs.PeerCertificates[0])
	if id == "" {
		return nil
	}
	reg.registerUntil(id, raw, connectionCertificateEnd(cs))
	// Register-after-sweep TOCTOU: an ADMIN kill-switch landing between the admission check and this
	// registration would have swept before we were visible. Re-check and refuse the handshake so the block
	// still takes effect. This denies a NEW connection (ordinary admission) — it is not an out-of-band teardown
	// of an established session.
	if reg.revoked != nil {
		if reason, gone := reg.revoked(id); gone {
			reg.unregisterConn(raw)
			log.Printf("transport_admission_denied reason=revoked_during_handshake identity=%q revoke_reason=%q", id, reason)
			return fmt.Errorf("transport admission: identity %q is revoked (%s)", id, reason)
		}
	}
	return nil
}

// CloseIdentity ends what an administrator's block ends: everything the identity's open connections are
// carrying. It returns how many connections it acted on. Idempotent: a no-op when the identity has none.
//
// A connection that carries multiplexed flows (a device's steer tunnel) has its FLOWS ended and is itself KEPT:
// the transfers stop, every new flow on it is refused (the steer-mux handler asks per flow), and the device goes
// on seeing an Edge that answers. Closing that connection instead reads, at the device, exactly like an outage —
// measured 2026-08-25, when three such closes opened a fail-open agent's circuit and sent a blocked device's
// traffic out unmediated. Every other connection is closed.
//
// The connections are collected under the lock and acted on OUTSIDE it (Close -> unregister re-takes the lock).
func (r *transportConnRegistry) CloseIdentity(id string) int {
	closed, kept, _ := r.endIdentity(id)
	return closed + kept
}

// endIdentity is CloseIdentity with its counts: connections closed, connections kept with their flows ended,
// and the flows ended on them.
func (r *transportConnRegistry) endIdentity(id string) (closed, kept, flows int) {
	if r == nil {
		return 0, 0, 0
	}
	id = normConnID(id)
	if id == "" {
		return 0, 0, 0
	}
	r.mu.Lock()
	set := r.conns[id]
	victims := make([]revocableConn, 0, len(set))
	enders := make([]func() int, 0, len(set))
	for c := range set {
		if end := r.flows[c]; end != nil {
			enders = append(enders, end)
			continue
		}
		victims = append(victims, c)
	}
	r.mu.Unlock()
	for _, end := range enders {
		flows += end()
	}
	for _, c := range victims {
		_ = c.Close()
	}
	return len(victims), len(enders), flows
}

// wrap returns a tracking listener over the RAW (pre-TLS) listener. Each accepted connection is wrapped in a
// trackedRawConn that unregisters itself on Close; the identity is attached later, during the TLS handshake
// (see secure_transport.go attachConnRegistryTracking). When the registry is nil the listener is returned
// unchanged (feature off).
//
// ★ It MUST wrap the raw listener, NOT the tls.Listener — do not "simplify" this back.
//
// The first version of this file wrapped the *tls.Conn that tls.NewListener returns, in a struct that embedded
// it and forwarded every method. That took the whole fleet offline on 2026-07-27: the mTLS handshake still
// succeeded and nothing errored on either side, but the real macOS NE could no longer carry a (T) tunnel.
// Established by live bisect against the real client (3f787f5b works / aa50744d broken / HEAD broken /
// this shape works), and narrowed to the wrapper — re-adding the revocation callback alone did not break it.
//
// The precise mechanism is NOT known. Three plausible explanations were each tested and disproven (r.TLS going
// nil, the ALPN h2 handoff being skipped, a hijacked tunnel not carrying bytes) — see the note on
// TestSecureTransportListenerSupportsHijackedTunnel. Handing the TLS layer a plain net.Conn and letting
// tls.NewListener produce an untouched *tls.Conn avoids the whole class, so that is what this does.
func (r *transportConnRegistry) wrap(ln net.Listener) net.Listener {
	if r == nil || ln == nil {
		return ln
	}
	return &trackingTransportListener{Listener: ln, reg: r}
}

type trackingTransportListener struct {
	net.Listener
	reg *transportConnRegistry
}

func (l *trackingTransportListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &trackedRawConn{Conn: c, reg: l.reg}, nil
}

// trackedRawConn is the raw (pre-TLS) connection handed to tls.NewListener. It exists only so the connection
// can remove itself from the registry when it closes; closing it also tears down the TLS session above it,
// which is what makes CloseIdentity an effective kill-switch.
type trackedRawConn struct {
	net.Conn
	reg *transportConnRegistry
}

func (c *trackedRawConn) Close() error {
	// A tunnel on this connection is ended first, and directly: everything it is doing for the device stops
	// here, not when its reader next notices the socket.
	endTunnel := c.reg.endTunnelOf(c)
	c.reg.unregisterConn(c)
	err := c.Conn.Close()
	if endTunnel != nil {
		endTunnel()
	}
	return err
}

// logCloseIdentity is what every Edge does when an administrator's block reaches it (the admin route on the node
// that took it, AdmissionRevocations' become-revoked hook on every node the block is distributed to).
func (r *transportConnRegistry) logCloseIdentity(identity, reason string) {
	closed, kept, flows := r.endIdentity(identity)
	if closed+kept > 0 {
		log.Printf("transport_session_revoked identity=%q reason=%q closed_live_connections=%d "+
			"tunnels_kept_with_flows_ended=%d flows_ended=%d (an administrator's block: what the device had open "+
			"is ended here, not only what it opens next; its steer tunnels stay so the block reads as a refusal "+
			"and not as an outage)", identity, reason, closed, kept, flows)
	}
}
