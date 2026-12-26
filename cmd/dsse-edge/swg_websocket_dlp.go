package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lantern-networks/dsse-core/dlp"
)

// DLP on the messages a client sends over a WebSocket.
//
// A WebSocket carries uploads that never appear as a request body: some AI services send the whole prompt as one
// text message. The Edge used to relay those bytes as they came, so a Block policy let them through and recorded
// nothing. Where a DLP policy applies, each message from the client is now inspected as one upload.
//
//   - The connection is opened without WebSocket extensions, so messages arrive uncompressed (extensions are
//     optional by RFC 6455, and an endpoint that offers none is answered with none).
//   - Frames keep their boundaries and their bytes. A message of up to dlpWholeBodyBytes leaves only once all of it
//     has been inspected, with the text it carries undone from its wrapping. For a longer one, under an interrupting
//     policy the bytes leave only as the guard clears them, exactly as for a request body; the end of a stopped message is never sent, so the
//     destination never receives it as a message.
//   - A stopped message ends the connection. The client is told with close code 1008 (policy violation).
//   - The policy is read again for every message, because one connection can stay open for days.
//
// Only the client's side is inspected. A value split over two messages is not put back together.

const (
	websocketDLPContentType = "websocket"

	websocketCloseProtocolError   = 1002
	websocketClosePolicyViolation = 1008

	websocketDLPSniffBytes = 512
	websocketDLPChunkBytes = 32 << 10
)

// errWebSocketProtocol marks client bytes that are not valid WebSocket frames. A server must fail such a
// connection (RFC 6455 5.1, 5.2, 5.5); relaying it would carry bytes nobody can inspect.
var errWebSocketProtocol = errors.New("websocket: the client broke the framing protocol")

// webSocketFrame is one frame of the client's stream that has been read and not yet fully relayed.
type webSocketFrame struct {
	raw        []byte // the header; for a control frame, the whole frame
	headerSent bool
	mask       [4]byte
	left       int64 // payload bytes still to relay
	sent       int64
	charged    int
}

// webSocketFrameBytes is what remembering a frame takes besides its bytes. A message may come in frames of one byte.
const webSocketFrameBytes = 96

type webSocketHeader struct {
	raw    []byte
	fin    bool
	opcode byte
	mask   [4]byte
	length int64
}

func readClientWebSocketHeader(r *bufio.Reader) (webSocketHeader, error) {
	var h webSocketHeader
	first, err := r.ReadByte()
	if err != nil {
		return h, err // a clean end between frames stays io.EOF
	}
	raw := make([]byte, 2, 14)
	raw[0] = first
	if raw[1], err = r.ReadByte(); err != nil {
		return h, noWebSocketEOF(err)
	}
	h.fin, h.opcode = raw[0]&0x80 != 0, raw[0]&0x0f
	if raw[0]&0x70 != 0 || raw[1]&0x80 == 0 { // no extension was negotiated; a client always masks
		return h, errWebSocketProtocol
	}
	extended := 0
	switch raw[1] & 0x7f {
	case 126:
		extended = 2
	case 127:
		extended = 8
	}
	raw = raw[:2+extended+4]
	if _, err := io.ReadFull(r, raw[2:]); err != nil {
		return h, noWebSocketEOF(err)
	}
	switch extended {
	case 0:
		h.length = int64(raw[1] & 0x7f)
	case 2:
		h.length = int64(binary.BigEndian.Uint16(raw[2:]))
	case 8:
		n := binary.BigEndian.Uint64(raw[2:])
		if n>>63 != 0 {
			return h, errWebSocketProtocol
		}
		h.length = int64(n)
	}
	copy(h.mask[:], raw[2+extended:])
	h.raw = raw
	switch h.opcode {
	case 0, 1, 2:
	case 8, 9, 10:
		if !h.fin || h.length > 125 {
			return h, errWebSocketProtocol
		}
		payload := make([]byte, h.length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return h, noWebSocketEOF(err)
		}
		h.raw = append(h.raw, payload...)
	default:
		return h, errWebSocketProtocol
	}
	return h, nil
}

func (h webSocketHeader) control() bool { return h.opcode >= 8 }

func noWebSocketEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func maskWebSocketPayload(p []byte, mask [4]byte, offset int64) {
	for i := range p {
		p[i] ^= mask[(offset+int64(i))&3]
	}
}

// webSocketMessage reads one client message as plain payload, across its fragments, and remembers the frames it
// came in so that the cleared bytes can be relayed in the same frames.
type webSocketMessage struct {
	src    *bufio.Reader
	dst    io.Writer
	frames []*webSocketFrame
	mask   [4]byte
	offset int64
	left   int64 // payload of the current frame still to read
	fin    bool
	hold   *dlp.Hold // charged for the frames that wait
}

func newWebSocketMessage(src *bufio.Reader, dst io.Writer, first webSocketHeader) *webSocketMessage {
	m := &webSocketMessage{src: src, dst: dst}
	m.enter(first)
	return m
}

func (m *webSocketMessage) enter(h webSocketHeader) {
	m.frames = append(m.frames, &webSocketFrame{raw: h.raw, mask: h.mask, left: h.length})
	m.mask, m.offset, m.left, m.fin = h.mask, 0, h.length, h.fin
}

// chargeLast reserves room for the frame that was just remembered. Without room the frame is kept, so that a caller
// that does not have to hold the message can go on.
func (m *webSocketMessage) chargeLast() error {
	f := m.frames[len(m.frames)-1]
	n := webSocketFrameBytes + cap(f.raw)
	if err := m.hold.Grow(n); err != nil {
		return err
	}
	f.charged = n
	return nil
}

// Read returns no bytes and no error after a frame without payload, so that whoever relays can send it on: such
// frames may follow each other without end.
func (m *webSocketMessage) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if m.left == 0 {
		if m.fin {
			return 0, io.EOF
		}
		h, err := readClientWebSocketHeader(m.src)
		if err != nil {
			return 0, noWebSocketEOF(err)
		}
		switch {
		case h.control(): // may arrive between fragments; relayed in its place
			m.frames = append(m.frames, &webSocketFrame{raw: h.raw})
		case h.opcode == 0:
			m.enter(h)
		default:
			return 0, errWebSocketProtocol
		}
		if err := m.chargeLast(); err != nil || m.left == 0 {
			return 0, err
		}
	}
	if int64(len(p)) > m.left {
		p = p[:m.left]
	}
	n, err := m.src.Read(p)
	maskWebSocketPayload(p[:n], m.mask, m.offset)
	m.offset += int64(n)
	m.left -= int64(n)
	if err != nil {
		return n, noWebSocketEOF(err)
	}
	return n, nil
}

// relay sends cleared payload in the frames it arrived in. A frame's header leaves with its first cleared byte.
func (m *webSocketMessage) relay(cleared []byte) error {
	out := make([]byte, 0, len(cleared)+32)
	for len(m.frames) > 0 {
		f := m.frames[0]
		if f.left > 0 && len(cleared) == 0 {
			break
		}
		if !f.headerSent {
			out = append(out, f.raw...)
			f.headerSent = true
		}
		n := f.left
		if n > int64(len(cleared)) {
			n = int64(len(cleared))
		}
		start := len(out)
		out = append(out, cleared[:n]...)
		maskWebSocketPayload(out[start:], f.mask, f.sent)
		cleared = cleared[n:]
		f.sent += n
		f.left -= n
		if f.left == 0 {
			m.hold.Shrink(f.charged)
			m.frames = m.frames[1:]
		}
	}
	if len(cleared) > 0 {
		return dlp.ErrInspectionFailed // more was cleared than was read: never guess where it belongs
	}
	if len(out) == 0 {
		return nil
	}
	_, err := m.dst.Write(out)
	return err
}

// webSocketServerFrames follows the destination's frames, to know when a close frame can be put between two.
type webSocketServerFrames struct {
	header  []byte
	payload uint64
	closed  bool // the destination sent its own close frame
}

func (s *webSocketServerFrames) advance(p []byte) {
	for len(p) > 0 {
		if s.payload > 0 {
			n := s.payload
			if n > uint64(len(p)) {
				n = uint64(len(p))
			}
			s.payload -= n
			p = p[n:]
			continue
		}
		s.header = append(s.header, p[0])
		p = p[1:]
		if len(s.header) < 2 {
			continue
		}
		size, extended := s.header[1]&0x7f, 0
		switch size {
		case 126:
			extended = 2
		case 127:
			extended = 8
		}
		need := 2 + extended
		if s.header[1]&0x80 != 0 {
			need += 4
		}
		if len(s.header) < need {
			continue
		}
		switch extended {
		case 0:
			s.payload = uint64(size)
		case 2:
			s.payload = uint64(binary.BigEndian.Uint16(s.header[2:]))
		case 8:
			s.payload = binary.BigEndian.Uint64(s.header[2:])
		}
		s.closed = s.closed || s.header[0]&0x0f == 8
		s.header = s.header[:0]
	}
}

func (s *webSocketServerFrames) betweenFrames() bool { return s.payload == 0 && len(s.header) == 0 }

func webSocketCloseFrame(code uint16, reason string) []byte {
	frame := []byte{0x88, byte(2 + len(reason)), 0, 0}
	binary.BigEndian.PutUint16(frame[2:], code)
	return append(frame, reason...)
}

// inspectedWebSocket stands in for the destination's side of the tunnel. The tunnel copies the client's bytes in
// through ReadFrom, where they are inspected, and reads the destination's bytes out unchanged.
type inspectedWebSocket struct {
	upstream io.ReadWriteCloser
	hook     *edgeSWGHTTPEgressDLPHook
	ctx      context.Context

	mu         sync.Mutex
	closeFrame []byte // set once the connection is stopped; what the client is told

	server webSocketServerFrames // used by Read only
	last   []byte
	ended  bool
}

func newInspectedWebSocket(ctx context.Context, upstream io.ReadWriteCloser, hook *edgeSWGHTTPEgressDLPHook) *inspectedWebSocket {
	// What was found is recorded even when the client has already gone.
	return &inspectedWebSocket{upstream: upstream, hook: hook, ctx: context.WithoutCancel(ctx)}
}

func (t *inspectedWebSocket) Close() error { return t.upstream.Close() }

// Write is refused so that no caller can send bytes past the inspection.
func (t *inspectedWebSocket) Write([]byte) (int, error) {
	return 0, errors.New("websocket dlp: the client's bytes are sent through ReadFrom")
}

func (t *inspectedWebSocket) stop(code uint16, reason string) {
	t.mu.Lock()
	if t.closeFrame == nil {
		t.closeFrame = webSocketCloseFrame(code, reason)
	}
	t.mu.Unlock()
	_ = t.upstream.Close() // wakes Read, which tells the client and ends the tunnel
}

func (t *inspectedWebSocket) stopped() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closeFrame
}

func (t *inspectedWebSocket) Read(p []byte) (int, error) {
	if !t.ended {
		n, err := t.upstream.Read(p)
		t.server.advance(p[:n])
		if err == nil {
			return n, nil
		}
		frame := t.stopped()
		if frame == nil {
			return n, err
		}
		t.ended = true
		if t.server.betweenFrames() && !t.server.closed {
			t.last = frame
		}
		if n > 0 {
			return n, nil
		}
	}
	if len(t.last) == 0 {
		return 0, io.EOF
	}
	n := copy(p, t.last)
	t.last = t.last[n:]
	return n, nil
}

// ReadFrom relays the client's messages until the client ends or a message is stopped. A stop is not an error of
// the relay: Read ends the tunnel once the client has been told.
func (t *inspectedWebSocket) ReadFrom(r io.Reader) (int64, error) {
	var read atomic.Int64
	src := bufio.NewReader(countedWebSocketSource{r: r, n: &read})
	buf := make([]byte, websocketDLPChunkBytes)
	for {
		h, err := readClientWebSocketHeader(src)
		if err == nil {
			switch {
			case h.control():
				_, err = t.upstream.Write(h.raw)
			case h.opcode == 0: // a continuation of nothing
				err = errWebSocketProtocol
			default:
				err = t.relayMessage(newWebSocketMessage(src, t.upstream, h), h.opcode == 1, buf)
			}
		}
		switch {
		case err == nil:
			continue
		case err == io.EOF:
			return read.Load(), nil
		case errors.Is(err, errWebSocketProtocol):
			t.stop(websocketCloseProtocolError, "")
			return read.Load(), nil
		case errors.Is(err, dlp.ErrBlocked):
			t.stop(websocketClosePolicyViolation, "Blocked by your organization's DLP policy")
			return read.Load(), nil
		case errors.Is(err, dlp.ErrInspectionFailed):
			t.stop(websocketClosePolicyViolation, "This message could not be inspected")
			return read.Load(), nil
		case t.stopped() != nil:
			return read.Load(), nil
		default:
			return read.Load(), err
		}
	}
}

// relayMessage inspects one message under the policy as it is now, and relays what may leave.
func (t *inspectedWebSocket) relayMessage(m *webSocketMessage, text bool, buf []byte) error {
	h := t.hook
	policy, missing := dlpPolicyFromDecision(h.dec, h.instanceClass, h.config.DLPPolicies)
	if missing == nil && len(policy.Rules) == 0 {
		return relayWebSocketMessage(m, m, buf)
	}
	// A message that fits is read whole and inspected with what it carries, as a request body is.
	enforced := missing != nil || policy.Interrupts()
	hold := newDLPHold(h.config)
	defer hold.Release()
	m.hold = hold
	whole, err := dlp.ReadHeld(m, dlpWholeBodyBytes+1, hold)
	noRoom := errors.Is(err, dlp.ErrRetentionLimit)
	if noRoom && enforced {
		return t.refuseForRoom()
	}
	if err != nil && !noRoom {
		return err
	}
	m.hold = nil // unless a guard holds more of it below; what already waits stays charged until the message has gone
	if noRoom {
		logWarnf("dlp websocket message NOT HELD for inspection (no room in the retention budget; dest=%s)", h.destination)
	}
	declared := "text/plain"
	if !text {
		declared = "application/octet-stream"
	}
	selected := dlpSelectedIdentifiers(policy)
	opts := dlpScanOptionsFor(h.config, h.dec.TenantID, selected)
	if len(whole) <= dlpWholeBodyBytes && !noRoom {
		opts.Hold = hold
		found := dlp.DetectBody(whole, declared, opts)
		if (found.Readable || found.Incomplete) && missing != nil {
			h.recordMissingPolicy(t.ctx, missing)
			return dlp.ErrInspectionFailed
		}
		findings := dlpFilterFindingsToSelected(found.Findings, selected)
		stopped := dlpPolicyStops(policy, findings)
		switch dlpIncompleteVerdict(h.config, policy, found, stopped, h.destination, websocketDLPContentType) {
		case dlpRefuseForRoom:
			return t.refuseForRoom()
		case dlpRefuseUninspectable:
			t.record(policy, findings, true)
			return dlp.ErrInspectionFailed
		}
		t.record(policy, findings, stopped)
		if stopped {
			return dlp.ErrBlocked
		}
		return relayWebSocketMessage(m, bytes.NewReader(whole), buf)
	}
	body := io.MultiReader(bytes.NewReader(whole), m)
	if !text {
		// As for a request body: a message declared binary is inspected when it is in fact text.
		if ok, _ := dlp.ShouldScan(http.DetectContentType(whole[:min(len(whole), websocketDLPSniffBytes)])); !ok {
			return relayWebSocketMessage(m, body, buf)
		}
	}
	if missing != nil {
		h.recordMissingPolicy(t.ctx, missing)
		return dlp.ErrInspectionFailed
	}
	if policy.Interrupts() {
		m.hold = hold
		guard := dlp.NewGuardReaderWithOptions(body, policy.TripThresholds(), opts)
		err := relayWebSocketMessage(m, guard, buf)
		findings := dlpFilterFindingsToSelected(guard.Findings(), selected)
		if closeErr := guard.Close(); closeErr != nil {
			log.Printf("dlp_guard_cleanup result=failed")
		}
		if guard.ResourceLimited() {
			return t.refuseForRoom()
		}
		t.record(policy, findings, guard.Tripped())
		return err
	}
	scanner := dlp.NewScannerWithOptions(opts)
	err = relayWebSocketMessage(m, io.TeeReader(body, scanner), buf)
	t.record(policy, dlpFilterFindingsToSelected(scanner.Findings(), selected), false)
	return err
}

func (t *inspectedWebSocket) refuseForRoom() error {
	emitEdgeSWGHTTPEgressDLPEvent(t.ctx, t.hook.config, t.hook.dec, "dlp_inspection_resource_exhausted", "warning",
		map[string]any{"dlp_metadata_scope": "non_secret", "dlp_action": "block", "reason": "undecided_body_retention_limit"}, time.Now())
	return dlp.ErrInspectionFailed
}

// relayWebSocketMessage relays a message's payload, read through its inspection, to the end of the message.
func relayWebSocketMessage(m *webSocketMessage, body io.Reader, buf []byte) error {
	for {
		n, err := body.Read(buf)
		if n > 0 || err == nil {
			if werr := m.relay(buf[:n]); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return m.relay(nil) // frames that carry no payload: an empty message, an empty last fragment
		}
		if err != nil {
			return err
		}
	}
}

func (t *inspectedWebSocket) record(policy dlp.Policy, findings []dlp.Finding, stopped bool) {
	if len(findings) == 0 && !stopped {
		return
	}
	h := t.hook
	counts := map[dlp.IdentifierType]int{}
	for _, f := range findings {
		counts[f.Type] = f.Count
	}
	action, _ := policy.Decide(counts)
	switch {
	case stopped && action == "":
		action = dlpRefusalAction(policy)
	case !stopped && action != dlp.ActionWarn:
		action = dlp.ActionObserve
	}
	appendEdgeSWGHTTPEgressDLPMatch(t.ctx, h.config, h.dec, websocketDLPContentType, findings, string(action),
		h.instanceClass, h.destination, string(policy.Rules[0].ID), dlpDeviceRiskConditionsFromDecision(h.dec, h.config.DLPPolicies), time.Now())
}

// installWebSocketDLP prepares the opening handshake of a WebSocket that a DLP policy applies to.
func (h *edgeSWGHTTPEgressDLPHook) installWebSocketDLP(req *http.Request) {
	h.instanceClass = dlpInstanceClassFor(h.config, h.dec)
	h.policy, h.missingPolicy = dlpPolicyFromDecision(h.dec, h.instanceClass, h.config.DLPPolicies)
	if h.missingPolicy != nil || len(h.policy.Rules) == 0 {
		return
	}
	h.websocket = true
	req.Header.Del("Sec-WebSocket-Extensions")
}

func (h *edgeSWGHTTPEgressDLPHook) recordMissingPolicy(ctx context.Context, missing *missingDLPPolicy) {
	emitEdgeSWGHTTPEgressDLPEvent(ctx, h.config, h.dec, "dlp_policy_unavailable", "warning",
		map[string]any{"dlp_action": "block", "dlp_rule_id": missing.ruleID, "dlp_policy_id": missing.policyID}, time.Now())
}

// inspectWebSocket puts the inspection into an accepted WebSocket. It reports false when the destination answered
// with an extension nobody offered: the messages could not be read, and RFC 6455 4.1 has the opener refuse it.
func (h *edgeSWGHTTPEgressDLPHook) inspectWebSocket(ctx context.Context, resp *http.Response) bool {
	if h == nil || !h.websocket {
		return true
	}
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || strings.TrimSpace(strings.Join(resp.Header.Values("Sec-WebSocket-Extensions"), "")) != "" {
		return false
	}
	resp.Body = newInspectedWebSocket(ctx, upstream, h)
	return true
}

// countedWebSocket counts what a tunnel carried, for the access log. The two directions run at once and one may
// outlive the tunnel's return, so the counts are atomic.
type countedWebSocket struct {
	io.ReadWriteCloser
	sent, received atomic.Int64
}

func (c *countedWebSocket) Read(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(p)
	c.received.Add(int64(n))
	return n, err
}

func (c *countedWebSocket) Write(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Write(p)
	c.sent.Add(int64(n))
	return n, err
}

func (c *countedWebSocket) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.ReadWriteCloser, countedWebSocketSource{r: r, n: &c.sent})
}

type countedWebSocketSource struct {
	r io.Reader
	n *atomic.Int64
}

func (c countedWebSocketSource) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}
