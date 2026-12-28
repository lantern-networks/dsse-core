package main

import (
	"encoding/binary"
	"net"
	"sync"
)

// This is the client accounting for edgeplane/steer_mux_flow_control.go. Only
// peers that agree on CONNECT use WINDOW frames; older Edges keep the old pipe.
// The window bounds buffered DATA for one paused reader, not throughput, total
// transfer size or connection lifetime. There is no connection-wide credit.
const (
	muxFlowControlHeader        = "X-Dsse-Mux-Flow-Control"
	muxFlowControlVersion       = "1"
	muxFrameWindow        uint8 = 7

	muxFlowWindowInitial = 1 << 20
	muxFlowWindowMax     = 16 << 20
	muxFlowCreditMax     = 1<<31 - 1
)

type muxFlowControl struct {
	mu      sync.Mutex
	cond    *sync.Cond
	over    bool
	credit  int64 // DATA bytes the Edge still permits us to send
	window  int64 // receive window, grown only while the application keeps up
	granted int64 // DATA bytes the Edge may still send
	taken   int64 // application reads not yet returned as credit
}

func newMuxFlowControl() *muxFlowControl {
	f := &muxFlowControl{credit: muxFlowWindowInitial, window: muxFlowWindowInitial, granted: muxFlowWindowInitial}
	f.cond = sync.NewCond(&f.mu)
	return f
}

func (f *muxFlowControl) take(want int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.credit == 0 && !f.over {
		f.cond.Wait()
	}
	if f.over {
		return 0, net.ErrClosed
	}
	n := min(int64(want), f.credit)
	f.credit -= n
	return int(n), nil
}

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

func (f *muxFlowControl) arrived(n int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if int64(n) > f.granted {
		return false
	}
	f.granted -= int64(n)
	return true
}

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

// Only the application reader sends WINDOW. A stalled transport write must not
// hold the shared demultiplexer and all the other flows behind it.
func (c *muxFlowConn) grant(n uint32) {
	if n == 0 {
		return
	}
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], n)
	_ = c.mux.writeFrameUnless(&c.closed, c.flowID, muxFrameWindow, payload[:])
}
