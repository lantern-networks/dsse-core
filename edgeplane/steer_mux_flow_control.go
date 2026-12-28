package edgeplane

import (
	"encoding/binary"
	"net"
	"net/http"
	"strings"
	"sync"
)

// Flow control for the flows of one steer mux.
//
// Many flows share one connection, so a reader that is slower than its sender cannot be held back by TCP: whoever
// stops reading the connection stops every flow on it. Without a way to say so, the agent kept up to 1 MiB for a slow
// application and then ended its flow, which cut a paused or rate-limited download; and the Edge stopped reading the
// connection while one slow upload was full, which held every other flow the device had on it.
//
// So each side says how much more of each flow it will take, as HTTP/2 does (RFC 9113, section 5.2):
//
//   - It is used only when both sides say so on the CONNECT: the agent sends SteerMuxFlowControlHeader with the value
//     SteerMuxFlowControlVersion, and an Edge that does the same answers with it. Otherwise nothing here applies, and
//     an agent and an Edge of different releases carry flows as they did.
//   - Each direction of a flow starts with muxFlowWindowInitial bytes of DATA payload that may be sent.
//   - WINDOW (both directions): payload = uint32 BE, the number of further DATA payload bytes the sender of the frame
//     will take for this flow. It is sent as the reader takes what arrived.
//   - A sender with nothing left waits. A flow sent more than was granted is ended.
//   - Only DATA payload is counted. There is no limit for the connection as a whole: nothing waits on another flow.
//
// The window is memory set aside for a reader that has stopped, not a speed. While the reader takes everything that
// arrives, the window doubles each time it is topped up, to muxFlowWindowMax, so that a long path is not held to one
// small window per round trip. A reader that is behind does not make it grow.
const (
	SteerMuxFlowControlHeader  = "X-Dsse-Mux-Flow-Control"
	SteerMuxFlowControlVersion = "1"

	muxFrameWindow uint8 = 7

	muxFlowWindowInitial = 1 << 20
	muxFlowWindowMax     = 16 << 20
	muxFlowCreditMax     = 1<<31 - 1
)

// SteerMuxPeerControlsFlows reports whether a CONNECT /steer-mux request asks for flow control.
func SteerMuxPeerControlsFlows(h http.Header) bool {
	return strings.TrimSpace(h.Get(SteerMuxFlowControlHeader)) == SteerMuxFlowControlVersion
}

// muxFlowControl is the accounting of one flow, in both directions.
type muxFlowControl struct {
	mu   sync.Mutex
	cond *sync.Cond
	over bool // the flow is closed here: a sender waiting for credit gives up

	credit  int64 // what may still be sent to the device
	waiting int   // writers waiting for the device to take more

	window  int64 // what the device may have sent and not yet read here
	granted int64 // what the device may still send
	taken   int64 // read here and not yet granted again
}

func newMuxFlowControl() *muxFlowControl {
	f := &muxFlowControl{credit: muxFlowWindowInitial, window: muxFlowWindowInitial, granted: muxFlowWindowInitial}
	f.cond = sync.NewCond(&f.mu)
	return f
}

// take waits until something may be sent and takes up to want of it.
func (f *muxFlowControl) take(want int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.credit <= 0 {
		if f.over {
			return 0, net.ErrClosed
		}
		f.waiting++
		f.cond.Wait()
		f.waiting--
	}
	n := min(int64(want), f.credit)
	f.credit -= n
	return int(n), nil
}

// add records a WINDOW frame. It reports false for one that no correct peer sends.
func (f *muxFlowControl) add(payload []byte) bool {
	if len(payload) != 4 {
		return false
	}
	n := int64(binary.BigEndian.Uint32(payload))
	f.mu.Lock()
	defer f.mu.Unlock()
	if n == 0 || f.credit+n > muxFlowCreditMax {
		return false
	}
	f.credit += n
	f.cond.Broadcast()
	return true
}

func (f *muxFlowControl) close() {
	f.mu.Lock()
	f.over = true
	f.cond.Broadcast()
	f.mu.Unlock()
}

// arrived records DATA from the device and reports whether it was within what was granted.
func (f *muxFlowControl) arrived(n int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if int64(n) > f.granted {
		return false
	}
	f.granted -= int64(n)
	return true
}

// read records n bytes taken by the reader (fewer than none when it put some back) and returns what to grant now, 0
// for nothing yet. keepingUp says that nothing more is waiting to be read.
func (f *muxFlowControl) read(n int, keepingUp bool) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.taken += int64(n)
	if f.over || f.taken < f.window/2 {
		return 0
	}
	grant := f.taken
	f.taken = 0
	if keepingUp && f.window < muxFlowWindowMax {
		grant += f.window
		f.window *= 2
	}
	f.granted += grant
	return uint32(grant)
}

// UseFlowControl turns flow control on for every flow of this mux. Call it before Run, and only when both sides said so.
func (m *steerMux) UseFlowControl() { m.flowControl = true }

// WaitsForDevice reports what is waiting to be sent on this flow until the device takes more: its application is there
// and is not reading, a paused download for one. How long such a flow is kept: flows_held_by_their_device.go.
func (c *MuxVirtualConn) WaitsForDevice() int {
	if c.flow == nil {
		return 0
	}
	c.flow.mu.Lock()
	defer c.flow.mu.Unlock()
	return c.flow.waiting
}

// grant tells the device that n more bytes of this flow will be taken. It is called by the flow's reader, never by the
// demux loop, which must not wait on a write.
func (c *MuxVirtualConn) grant(n uint32) {
	if n == 0 {
		return
	}
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], n)
	_ = c.mux.writeFrameUnless(&c.ended, c.flowID, muxFrameWindow, payload[:])
}

// inboundCap bounds what is held of a flow for its reader. With flow control the device is held to its window before
// this is reached.
func (c *MuxVirtualConn) inboundCap() int {
	if c.flow != nil {
		return muxFlowWindowMax
	}
	return muxVirtualConnCap
}
