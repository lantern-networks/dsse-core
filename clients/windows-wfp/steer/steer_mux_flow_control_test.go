package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

type flowControlFrame struct {
	id      uint32
	typ     uint8
	payload []byte
}

type flowControlPeer struct {
	t      *testing.T
	m      *steerMuxClient
	conn   net.Conn
	frames <-chan flowControlFrame
}

// Exercise the real CONNECT and readLoop, using only a loopback test Edge.
func newFlowControlPeer(t *testing.T, version string) *flowControlPeer {
	t.Helper()
	stubMuxDeviceHeaders(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	type accepted struct {
		conn net.Conn
		r    *bufio.Reader
		err  error
	}
	ready := make(chan accepted, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			ready <- accepted{err: err}
			return
		}
		r := bufio.NewReader(conn)
		req, err := http.ReadRequest(r)
		if err == nil && (req.Method != "CONNECT" || req.RequestURI != "/steer-mux" || req.Header.Get(muxFlowControlHeader) != "1") {
			err = fmt.Errorf("CONNECT did not offer flow control: %s %s %v", req.Method, req.RequestURI, req.Header)
		}
		if err == nil {
			header := ""
			if version != "" {
				header = "x-dsse-mux-flow-control: " + version + "\r\n"
			}
			_, err = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n"+header+"\r\n")
		}
		if err != nil {
			_ = conn.Close()
		}
		ready <- accepted{conn, r, err}
	}()
	m, openErr := openSteerMux(edgeConfig{edgeURL: "http://" + ln.Addr().String()}, time.Second)
	a := <-ready
	if a.err != nil {
		t.Fatal(a.err)
	}
	t.Cleanup(func() { _ = a.conn.Close() })
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(m.teardown)
	frames := make(chan flowControlFrame, 32)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		defer close(frames)
		for {
			var hdr [muxHeaderLen]byte
			if _, err := io.ReadFull(a.r, hdr[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(hdr[5:])
			if n > 4<<20 { // Test peer also accepts the legacy unsplit Write.
				return
			}
			p := make([]byte, n)
			if _, err := io.ReadFull(a.r, p); err != nil {
				return
			}
			select {
			case frames <- flowControlFrame{binary.BigEndian.Uint32(hdr[:4]), hdr[4], p}:
			case <-done:
				return
			}
		}
	}()
	return &flowControlPeer{t, m, a.conn, frames}
}

func (p *flowControlPeer) next() flowControlFrame {
	p.t.Helper()
	select {
	case f, ok := <-p.frames:
		if !ok {
			p.t.Fatal("mux ended while a frame was expected")
		}
		return f
	case <-time.After(3 * time.Second):
		p.t.Fatal("expected frame did not arrive")
		return flowControlFrame{}
	}
}

func (p *flowControlPeer) quiet() {
	p.t.Helper()
	select {
	case f, ok := <-p.frames:
		p.t.Fatalf("unexpected frame while waiting (open=%v): id=%d type=%d length=%d", ok, f.id, f.typ, len(f.payload))
	case <-time.After(50 * time.Millisecond):
	}
}

func (p *flowControlPeer) open() *muxFlowConn {
	p.t.Helper()
	c, err := p.m.openFlow("flow.test:443")
	if err != nil {
		p.t.Fatal(err)
	}
	f := p.next()
	if f.id != c.flowID || f.typ != muxFrameOpen {
		p.t.Fatalf("expected OPEN, got %+v", f)
	}
	return c
}

func (p *flowControlPeer) send(id uint32, typ uint8, data []byte) {
	p.t.Helper()
	var hdr [muxHeaderLen]byte
	binary.BigEndian.PutUint32(hdr[:4], id)
	hdr[4] = typ
	binary.BigEndian.PutUint32(hdr[5:], uint32(len(data)))
	_ = p.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := p.conn.Write(append(hdr[:], data...)); err != nil {
		p.t.Fatal(err)
	}
	_ = p.conn.SetWriteDeadline(time.Time{})
}

func flowWindow(n uint32) []byte {
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, n)
	return p
}

func flowPattern(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*17 + i/251)
	}
	return p
}

func readFlowBytes(t *testing.T, c *muxFlowConn, n int) []byte {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data := make([]byte, n)
		_, err := io.ReadFull(c, data)
		done <- result{data, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.data
	case <-time.After(3 * time.Second):
		t.Fatal("application read did not complete")
		return nil
	}
}

func TestMuxFlowControlNegotiatesOnlyVersionOne(t *testing.T) {
	for _, version := range []string{"1", " 1 ", "", "2", "true"} {
		t.Run("version="+version, func(t *testing.T) {
			p := newFlowControlPeer(t, version)
			c := p.open()
			want := version == "1" || version == " 1 "
			if p.m.flowControl != want || (c.flow != nil) != want {
				t.Fatalf("negotiated=%v flow=%v, want %v", p.m.flowControl, c.flow != nil, want)
			}
			capacity := muxFlowBufCap
			if want {
				capacity = muxFlowWindowMax
			}
			if c.inbound.cap != capacity {
				t.Fatalf("buffer cap=%d, want %d", c.inbound.cap, capacity)
			}
		})
	}
}

func TestMuxFlowControlPausedDownloadResumesInOrderAndOtherFlowProgresses(t *testing.T) {
	p := newFlowControlPeer(t, "1")
	slow, fast := p.open(), p.open()
	want := flowPattern(5<<20 + 123)
	for sent := 0; sent < muxFlowWindowInitial; sent += 256 << 10 {
		p.send(slow.flowID, muxFrameData, want[sent:sent+256<<10])
	}
	p.send(fast.flowID, muxFrameData, []byte("other flow"))
	if got := string(readFlowBytes(t, fast, len("other flow"))); got != "other flow" {
		t.Fatal(got)
	}
	p.quiet() // No WINDOW until the application reads, and no CLOSE at its window.
	if p.m.lookup(slow.flowID) != slow {
		t.Fatal("paused download was cut")
	}
	done := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(slow); done <- b }()
	sent := muxFlowWindowInitial
	for sent < len(want) {
		f := p.next()
		if f.id != slow.flowID || f.typ != muxFrameWindow || len(f.payload) != 4 {
			t.Fatalf("expected download WINDOW, got id=%d type=%d", f.id, f.typ)
		}
		credit := int(binary.BigEndian.Uint32(f.payload))
		for credit > 0 && sent < len(want) {
			n := min(credit, len(want)-sent, 256<<10)
			p.send(slow.flowID, muxFrameData, want[sent:sent+n])
			sent += n
			credit -= n
		}
	}
	p.send(slow.flowID, muxFrameClose, nil)
	select {
	case got := <-done:
		if !bytes.Equal(got, want) {
			t.Fatalf("download lost or reordered bytes: got %d, want %d", len(got), len(want))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("download did not finish after peer CLOSE")
	}
}

func TestMuxFlowControlWriteWaitsSplitsAndResumes(t *testing.T) {
	p := newFlowControlPeer(t, "1")
	c, other := p.open(), p.open()
	want := flowPattern(3<<20 + 97)
	done := make(chan error, 1)
	go func() {
		n, err := c.Write(want)
		if err == nil && n != len(want) {
			err = fmt.Errorf("wrote %d of %d", n, len(want))
		}
		done <- err
	}()
	f := p.next()
	if f.id != c.flowID || f.typ != muxFrameData || !bytes.Equal(f.payload, want[:muxFlowWindowInitial]) {
		t.Fatal("first send was not exactly the initial credit")
	}
	p.quiet()
	if _, err := other.Write([]byte("upload")); err != nil {
		t.Fatal(err)
	}
	if f := p.next(); f.id != other.flowID || string(f.payload) != "upload" {
		t.Fatal("blocked upload held another flow")
	}
	p.send(c.flowID, muxFrameWindow, flowWindow(13))
	f = p.next()
	got := append(append([]byte(nil), want[:muxFlowWindowInitial]...), f.payload...)
	if f.id != c.flowID || f.typ != muxFrameData || len(f.payload) != 13 {
		t.Fatal("writer did not consume exactly the small additional grant")
	}
	p.quiet()
	p.send(c.flowID, muxFrameWindow, flowWindow(uint32(len(want)-len(got))))
	for len(got) < len(want) {
		f := p.next()
		if f.id != c.flowID || f.typ != muxFrameData || len(f.payload) > muxMaxFrameLen {
			t.Fatal("large Write was not split into DATA frames")
		}
		got = append(got, f.payload...)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("split Write reordered bytes")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("writer did not finish")
	}
}

func TestMuxFlowControlCloseWakesCreditWaiter(t *testing.T) {
	for _, mode := range []string{"local", "peer", "transport"} {
		t.Run(mode, func(t *testing.T) {
			p := newFlowControlPeer(t, "1")
			c := p.open()
			type result struct {
				n   int
				err error
			}
			done := make(chan result, 1)
			go func() { n, err := c.Write(make([]byte, 2*muxFlowWindowInitial)); done <- result{n, err} }()
			if f := p.next(); len(f.payload) != muxFlowWindowInitial {
				t.Fatal("initial credit not consumed")
			}
			p.quiet()
			if mode == "local" {
				// Even when CLOSE cannot reach the wire, the credit waiter must wake.
				p.m.writeMu.Lock()
				defer p.m.writeMu.Unlock()
				go c.Close()
			} else if mode == "peer" {
				p.send(c.flowID, muxFrameClose, nil)
			} else {
				_ = p.conn.Close()
			}
			select {
			case r := <-done:
				if r.n != muxFlowWindowInitial || !errors.Is(r.err, net.ErrClosed) {
					t.Fatalf("closed write: n=%d err=%v", r.n, r.err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("closed flow left its writer waiting")
			}
		})
	}
}

func TestMuxFlowControlPeerCloseDrainsWithoutGranting(t *testing.T) {
	p := newFlowControlPeer(t, "1")
	c := p.open()
	want := flowPattern(muxFlowWindowInitial)
	p.send(c.flowID, muxFrameData, want)
	p.send(c.flowID, muxFrameClose, nil)
	if !waitFor(time.Second, func() bool { return c.edgeClosed.Load() }) {
		t.Fatal("peer CLOSE not processed")
	}
	got := readFlowBytes(t, c, len(want))
	if !bytes.Equal(got, want) {
		t.Fatal("peer CLOSE discarded buffered DATA")
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("drained read: %v", err)
	}
	if n, err := c.Write([]byte("after close")); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed flow with unused credit accepted DATA: %d, %v", n, err)
	}
	p.quiet()
}

func TestMuxFlowControlLegacyKeepsBufferAndSendsNoWindow(t *testing.T) {
	p := newFlowControlPeer(t, "")
	c := p.open()
	p.send(c.flowID, muxFrameData, make([]byte, muxFlowWindowInitial))
	readFlowBytes(t, c, muxFlowWindowInitial)
	p.send(c.flowID, muxFrameWindow, nil) // Legacy code ignored this unknown type.
	p.quiet()
	if _, err := c.Write(make([]byte, 2*muxFlowWindowInitial)); err != nil {
		t.Fatal(err)
	}
	if f := p.next(); f.typ != muxFrameData || len(f.payload) != 2*muxFlowWindowInitial {
		t.Fatal("legacy Write behavior changed")
	}
	p.send(c.flowID, muxFrameData, make([]byte, muxFlowBufCap))
	p.send(c.flowID, muxFrameData, []byte{1})
	if f := p.next(); f.id != c.flowID || f.typ != muxFrameClose {
		t.Fatal("legacy full buffer no longer closes just its flow")
	}
	if c.flow != nil || c.inbound.cap != muxFlowBufCap {
		t.Fatal("legacy flow changed its buffer or accounting")
	}
}

func TestMuxFlowControlOverWindowClosesOnlyOffenderWithoutBlockingReader(t *testing.T) {
	p := newFlowControlPeer(t, "1")
	bad, good := p.open(), p.open()
	p.m.writeMu.Lock()
	defer p.m.writeMu.Unlock()
	p.send(bad.flowID, muxFrameData, make([]byte, muxFlowWindowInitial))
	p.send(bad.flowID, muxFrameData, []byte{1})
	p.send(good.flowID, muxFrameData, []byte("still works"))
	if got := string(readFlowBytes(t, good, len("still works"))); got != "still works" {
		t.Fatal(got)
	}
	if p.m.lookup(bad.flowID) != nil || !p.m.healthy() {
		t.Fatal("over-window peer did not lose only its offending flow")
	}
}

func TestMuxFlowControlMalformedWindowEndsConnection(t *testing.T) {
	for name, data := range map[string][]byte{
		"empty": nil, "short": {1, 2, 3}, "long": {1, 2, 3, 4, 5},
		"zero": flowWindow(0), "overflow": flowWindow(muxFlowCreditMax), "uint32max": flowWindow(^uint32(0)),
	} {
		t.Run(name, func(t *testing.T) {
			p := newFlowControlPeer(t, "1")
			c, other := p.open(), p.open()
			p.send(c.flowID, muxFrameWindow, data)
			select {
			case <-p.m.dead:
			case <-time.After(3 * time.Second):
				t.Fatal("malformed WINDOW left the connection open")
			}
			if !waitFor(time.Second, func() bool { return c.closed.Load() && other.closed.Load() }) {
				t.Fatal("malformed WINDOW did not close every flow")
			}
		})
	}
}

func TestMuxFlowControlUnknownWindowIsIgnoredAndCreditBoundaryIsExact(t *testing.T) {
	p := newFlowControlPeer(t, "1")
	c := p.open()
	p.send(0, muxFrameWindow, nil)
	p.send(c.flowID+100, muxFrameWindow, flowWindow(0))
	p.send(c.flowID, muxFrameWindow, flowWindow(muxFlowCreditMax-muxFlowWindowInitial))
	p.send(c.flowID, muxFrameData, []byte("ok"))
	if got := string(readFlowBytes(t, c, 2)); got != "ok" || !p.m.healthy() {
		t.Fatal("ignored WINDOW or exact maximum credit ended the mux")
	}
	p.send(c.flowID, muxFrameWindow, flowWindow(1))
	select {
	case <-p.m.dead:
	case <-time.After(3 * time.Second):
		t.Fatal("credit above signed 31-bit maximum was accepted")
	}
}

func TestMuxFlowControlReadThresholdAndGrowthFollowBufferedBytes(t *testing.T) {
	p := newFlowControlPeer(t, "1")
	c := p.open()
	p.send(c.flowID, muxFrameData, make([]byte, muxFlowWindowInitial))
	readFlowBytes(t, c, muxFlowWindowInitial/4)
	p.quiet()
	readFlowBytes(t, c, muxFlowWindowInitial/4)
	f := p.next()
	if f.typ != muxFrameWindow || binary.BigEndian.Uint32(f.payload) != muxFlowWindowInitial/2 {
		t.Fatal("reader behind grew the window or returned the wrong credit")
	}
	readFlowBytes(t, c, muxFlowWindowInitial/2)
	f = p.next()
	if f.typ != muxFrameWindow || binary.BigEndian.Uint32(f.payload) != muxFlowWindowInitial+muxFlowWindowInitial/2 {
		t.Fatal("reader that caught up did not double the window")
	}
}

func TestMuxFlowControlWindowGrowthStopsAtMemoryBound(t *testing.T) {
	quick, slow := newMuxFlowControl(), newMuxFlowControl()
	for i := 0; i < 4096; i++ {
		for _, f := range []*muxFlowControl{quick, slow} {
			if !f.arrived(256 << 10) {
				t.Fatal("valid DATA rejected")
			}
			f.read(256<<10, f == quick)
			if f.granted > f.window {
				t.Fatal("grant exceeds receive memory window")
			}
		}
	}
	if quick.window != muxFlowWindowMax || slow.window != muxFlowWindowInitial {
		t.Fatalf("quick window=%d slow=%d", quick.window, slow.window)
	}
}

func TestMuxFlowControlGrownWindowCanBeBufferedWhilePaused(t *testing.T) {
	p := newFlowControlPeer(t, "1")
	c, other := p.open(), p.open()
	p.send(c.flowID, muxFrameData, make([]byte, muxFlowWindowInitial))
	readFlowBytes(t, c, muxFlowWindowInitial)
	f := p.next()
	if f.typ != muxFrameWindow || binary.BigEndian.Uint32(f.payload) != 2*muxFlowWindowInitial {
		t.Fatal("drained initial window did not grow")
	}
	want := flowPattern(2 * muxFlowWindowInitial)
	for start := 0; start < len(want); start += muxMaxFrameLen {
		p.send(c.flowID, muxFrameData, want[start:start+muxMaxFrameLen])
	}
	// Processing this later DATA proves the entire enlarged window was dispatched.
	p.send(other.flowID, muxFrameData, []byte("barrier"))
	readFlowBytes(t, other, len("barrier"))
	if p.m.lookup(c.flowID) != c {
		t.Fatal("valid enlarged window was cut at the old buffer cap")
	}
	p.send(c.flowID, muxFrameClose, nil)
	if !waitFor(time.Second, func() bool { return c.edgeClosed.Load() }) {
		t.Fatal("peer CLOSE not processed")
	}
	if got := readFlowBytes(t, c, len(want)); !bytes.Equal(got, want) {
		t.Fatal("enlarged buffered window did not drain intact")
	}
	p.quiet()
}
