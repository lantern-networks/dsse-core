package edgeplane

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// newFlowControlledMux is newMuxUnderTest with flow control agreed.
func newFlowControlledMux(t *testing.T, handle func(vc *MuxVirtualConn)) *muxUnderTest {
	t.Helper()
	edge, device := net.Pipe()
	u := &muxUnderTest{t: t, m: NewSteerMux(edge), device: device, opened: make(chan *MuxVirtualConn, 8)}
	u.m.UseFlowControl()
	go u.m.Run(func(_ uint32, _ string, vc *MuxVirtualConn) {
		u.opened <- vc
		handle(vc)
	})
	t.Cleanup(func() { _ = device.Close(); _ = edge.Close() })
	return u
}

func window(n uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return string(b[:])
}

type countedFrame struct {
	flow    uint32
	typ     uint8
	payload []byte
}

// readFrames delivers what the Edge sends until the connection ends.
func (u *muxUnderTest) readFrames() <-chan countedFrame {
	out := make(chan countedFrame, 4096)
	go func() {
		defer close(out)
		for {
			var hdr [muxHeaderLen]byte
			if _, err := io.ReadFull(u.device, hdr[:]); err != nil {
				return
			}
			p := make([]byte, binary.BigEndian.Uint32(hdr[5:9]))
			if _, err := io.ReadFull(u.device, p); err != nil {
				return
			}
			out <- countedFrame{binary.BigEndian.Uint32(hdr[0:4]), hdr[4], p}
		}
	}()
	return out
}

// dataUntilQuiet adds up the DATA of a flow until nothing arrives for a while.
func dataUntilQuiet(frames <-chan countedFrame, flow uint32) int {
	total := 0
	for {
		select {
		case f, ok := <-frames:
			if !ok {
				return total
			}
			if f.flow == flow && f.typ == muxFrameData {
				total += len(f.payload)
			}
		case <-time.After(150 * time.Millisecond):
			return total
		}
	}
}

// A download whose reader has stopped: the Edge sends what the device will take and waits, another flow on the same
// tunnel goes on, and the download goes on when the device takes more. Nothing is lost.
func TestASlowReaderHoldsItsOwnFlowOnlyAndIsNotCut(t *testing.T) {
	const size = 5 << 20
	var written atomic.Int64
	u := newFlowControlledMux(t, func(vc *MuxVirtualConn) {
		n := 64 << 10
		if vc.flowID == 1 {
			n = size
		}
		w, err := vc.Write(make([]byte, n))
		if err != nil {
			t.Errorf("flow %d: %v", vc.flowID, err)
		}
		if vc.flowID == 1 {
			written.Store(int64(w))
		}
	})
	frames := u.readFrames()
	u.send(1, muxFrameOpen, "slow.test:443")
	got := dataUntilQuiet(frames, 1)
	if got != muxFlowWindowInitial {
		t.Fatalf("sent %d bytes to a reader that takes nothing, want its window of %d", got, muxFlowWindowInitial)
	}
	u.send(2, muxFrameOpen, "quick.test:443")
	if n := dataUntilQuiet(frames, 2); n != 64<<10 {
		t.Fatalf("another flow on the tunnel got %d bytes while the slow one waited", n)
	}
	for got < size {
		u.send(1, muxFrameWindow, window(1<<20))
		n := dataUntilQuiet(frames, 1)
		if n > 1<<20 {
			t.Fatalf("sent %d bytes for a grant of %d", n, 1<<20)
		}
		if n == 0 {
			t.Fatalf("nothing more came after %d bytes although the device takes more", got)
		}
		got += n
	}
	if written.Load() != size || got != size {
		t.Fatalf("wrote %d, the device got %d, want %d", written.Load(), got, size)
	}
}

// An upload whose destination is slow does not stop the tunnel: the device is held to the window, and a flow opened
// after it is served.
func TestASlowUploadDoesNotHoldTheTunnel(t *testing.T) {
	take := make(chan struct{})
	total := make(chan int64, 1)
	u := newFlowControlledMux(t, func(vc *MuxVirtualConn) {
		if vc.flowID == 1 {
			<-take
			n, _ := io.Copy(io.Discard, vc)
			total <- n
			return
		}
		_, _ = vc.Write([]byte("served"))
	})
	frames := u.readFrames()
	u.send(1, muxFrameOpen, "slow.test:443")
	chunk := string(make([]byte, 256<<10))
	for i := 0; i < muxFlowWindowInitial/len(chunk); i++ {
		u.send(1, muxFrameData, chunk)
	}
	u.send(2, muxFrameOpen, "quick.test:443")
	if n := dataUntilQuiet(frames, 2); n != len("served") {
		t.Fatalf("the flow opened behind a full upload got %d bytes", n)
	}
	// The destination takes the rest: the device is told, and by more than it sent, because the reader kept up.
	close(take)
	granted, deadline := 0, time.After(2*time.Second)
	for granted < muxFlowWindowInitial {
		select {
		case f := <-frames:
			if f.flow == 1 && f.typ == muxFrameWindow {
				granted += int(binary.BigEndian.Uint32(f.payload))
			}
		case <-deadline:
			t.Fatalf("granted %d bytes after the reader took %d", granted, muxFlowWindowInitial)
		}
	}
	for i := 0; i < granted/len(chunk); i++ {
		u.send(1, muxFrameData, chunk)
	}
	u.send(1, muxFrameClose, "")
	want := int64(muxFlowWindowInitial + granted/len(chunk)*len(chunk))
	select {
	case n := <-total:
		if n != want {
			t.Fatalf("the destination got %d bytes, want %d", n, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the upload did not finish")
	}
}

// The window grows while the reader keeps up, to its bound, and never for one that is behind.
func TestTheWindowGrowsOnlyForAReaderThatKeepsUp(t *testing.T) {
	quick, slow := newMuxFlowControl(), newMuxFlowControl()
	for i := 0; i < 4096; i++ {
		for _, f := range []*muxFlowControl{quick, slow} {
			if !f.arrived(256 << 10) {
				t.Fatal("a device that sends what was granted went over the window")
			}
			f.read(256<<10, f == quick)
			if f.granted > f.window {
				t.Fatalf("granted %d with a window of %d", f.granted, f.window)
			}
		}
	}
	if quick.window != muxFlowWindowMax {
		t.Fatalf("window of a reader that keeps up: %d, want %d", quick.window, muxFlowWindowMax)
	}
	if slow.window != muxFlowWindowInitial {
		t.Fatalf("window of a reader that is behind: %d, want %d", slow.window, muxFlowWindowInitial)
	}
}

// What a device may make the Edge hold is bounded: beyond the window the flow is ended, and only that flow.
func TestADeviceThatIgnoresTheWindowLosesItsFlow(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	u := newFlowControlledMux(t, func(vc *MuxVirtualConn) {
		if vc.flowID == 1 {
			<-release
			return
		}
		_, _ = vc.Write([]byte("served"))
	})
	frames := u.readFrames()
	u.send(1, muxFrameOpen, "a.test:443")
	vc := u.flow()
	u.send(1, muxFrameData, string(make([]byte, muxFlowWindowInitial)))
	u.send(1, muxFrameData, "x")
	select {
	case <-vc.Closed():
	case <-time.After(2 * time.Second):
		t.Fatal("a flow that was sent more than its window is still open")
	}
	u.send(2, muxFrameOpen, "b.test:443")
	if n := dataUntilQuiet(frames, 2); n != len("served") {
		t.Fatalf("another flow got %d bytes", n)
	}
}

// A write waiting for the device to take more ends with the flow, however it ends.
func TestAWriteWaitingForTheWindowEndsWithTheFlow(t *testing.T) {
	for name, end := range map[string]func(u *muxUnderTest){
		"the device closes the flow": func(u *muxUnderTest) { u.send(1, muxFrameClose, "") },
		"an administrator's block":   func(u *muxUnderTest) { u.m.EndFlows() },
		"the tunnel ends":            func(u *muxUnderTest) { u.m.End() },
		"the connection is lost":     func(u *muxUnderTest) { _ = u.device.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan error, 1)
			u := newFlowControlledMux(t, func(vc *MuxVirtualConn) {
				_, err := vc.Write(make([]byte, 3<<20))
				done <- err
			})
			frames := u.readFrames()
			u.send(1, muxFrameOpen, "a.test:443")
			dataUntilQuiet(frames, 1)
			end(u)
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("the write reported success")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("the write is still waiting")
			}
		})
	}
}

// An agent that did not ask for flow control is served as before: no WINDOW is sent and nothing waits for one.
func TestWithoutAgreementNothingChanges(t *testing.T) {
	u := newMuxUnderTest(t, func(vc *MuxVirtualConn) {
		if _, err := vc.Write(make([]byte, 3<<20)); err != nil {
			t.Errorf("write: %v", err)
		}
		_, _ = io.Copy(io.Discard, vc)
	})
	frames := u.readFrames()
	u.send(1, muxFrameOpen, "a.test:443")
	if n := dataUntilQuiet(frames, 1); n != 3<<20 {
		t.Fatalf("got %d bytes", n)
	}
	for i := 0; i < 8; i++ {
		u.send(1, muxFrameData, string(make([]byte, 512<<10)))
	}
	u.send(1, muxFrameClose, "")
	for {
		select {
		case f := <-frames:
			if f.typ == muxFrameWindow {
				t.Fatal("a WINDOW frame went to an agent that does not know it")
			}
			continue
		case <-time.After(150 * time.Millisecond):
		}
		break
	}
}

func TestFlowControlIsAskedForByItsVersion(t *testing.T) {
	for value, want := range map[string]bool{"1": true, " 1 ": true, "": false, "2": false, "true": false} {
		h := http.Header{}
		if value != "" {
			h.Set(SteerMuxFlowControlHeader, value)
		}
		if got := SteerMuxPeerControlsFlows(h); got != want {
			t.Errorf("%q: %v, want %v", value, got, want)
		}
	}
}

// A download that is paused for longer than the idle bound is still there when the application reads on; the same flow
// with nothing to send is reclaimed. Asked through the wrapper the Edge puts around a flow whose first bytes it read.
func TestAPausedDownloadIsNotAnIdleFlow(t *testing.T) {
	const idle = 200 * time.Millisecond
	for name, c := range map[string]struct {
		send int
		kept bool
	}{"paused with more to come": {2 << 20, true}, "nothing to send": {1000, false}} {
		t.Run(name, func(t *testing.T) {
			u := newFlowControlledMux(t, func(vc *MuxVirtualConn) {
				here, upstream := net.Pipe()
				go func() { _, _ = upstream.Write(make([]byte, c.send)) }()
				bridgeNetworkExtensionRuntimeCopyTunnelWithIdleTimeout(t.Context(),
					&NetworkExtensionLabTLSPrefixedConn{Conn: vc}, here, idle)
			})
			frames := u.readFrames()
			u.send(1, muxFrameOpen, "a.test:443")
			vc := u.flow()
			got := dataUntilQuiet(frames, 1)
			select {
			case <-vc.Closed():
				if c.kept {
					t.Fatal("the paused download was ended")
				}
				return
			case <-time.After(5 * idle):
				if !c.kept {
					t.Fatal("an idle flow was not reclaimed")
				}
			}
			u.send(1, muxFrameWindow, window(4<<20))
			if got += dataUntilQuiet(frames, 1); got != c.send {
				t.Fatalf("got %d of %d bytes", got, c.send)
			}
		})
	}
}

// Flows their devices hold are kept while there is room. When there is none, the device that holds the most loses what it
// has held the longest, whoever came last.
func TestRoomForHeldFlowsIsMadeAtTheDeviceThatHoldsTheMost(t *testing.T) {
	h := newHeldFlows(4)
	still := func() bool { return false }
	hold := func(device string, waiting int) *heldFlow {
		f := newHeldFlow(device)
		h.hold(f, waiting, still)
		return f
	}
	ended := func(f *heldFlow) bool {
		select {
		case <-f.ended:
			return true
		default:
			return false
		}
	}
	a1, a2, a3 := hold("a", 1), hold("a", 1), hold("a", 1)
	b := hold("b", 1)
	for _, f := range []*heldFlow{a1, a2, a3, b} {
		if ended(f) {
			t.Fatal("a flow was ended while there was room")
		}
	}
	c := hold("c", 1)
	if !ended(a1) || ended(a2) || ended(a3) || ended(b) || ended(c) {
		t.Fatal("room was not made at the longest held flow of the device that holds the most")
	}
	h.hold(a1, 1, still) // its watchdog may ask once more before it sees the end
	if h.held != 4 {
		t.Fatalf("held %d, want 4", h.held)
	}
	h.release(a2)
	h.release(a2)
	h.hold(b, 2, still) // a second reply waits on the same connection
	if h.held != 4 || ended(a3) || ended(b) || ended(c) {
		t.Fatalf("held %d after one was released", h.held)
	}
	h.hold(c, 1, still)
	h.hold(c, 9, still)
	if !ended(c) || ended(a3) || ended(b) || h.held != 3 {
		t.Fatalf("held %d: the device that holds the most was not the one to make room", h.held)
	}
}

// The same through the bridge: with room for one, the second download a device leaves behind ends the first, and one that
// moved in the meantime does not count.
func TestADownloadLeftBehindMakesRoom(t *testing.T) {
	before := flowsHeldByTheirDevice
	flowsHeldByTheirDevice = newHeldFlows(1)
	t.Cleanup(func() { flowsHeldByTheirDevice = before })
	const idle = 200 * time.Millisecond
	u := newFlowControlledMux(t, func(vc *MuxVirtualConn) {
		here, upstream := net.Pipe()
		go func() { _, _ = upstream.Write(make([]byte, 3<<20)) }()
		bridgeNetworkExtensionRuntimeCopyTunnelWithIdleTimeout(t.Context(), vc, here, idle)
	})
	frames := u.readFrames()
	closed := func(vc *MuxVirtualConn) bool {
		select {
		case <-vc.Closed():
			return true
		case <-time.After(4 * idle):
			return false
		}
	}
	u.send(1, muxFrameOpen, "a.test:443")
	first := u.flow()
	dataUntilQuiet(frames, 1)
	if closed(first) {
		t.Fatal("the only held flow was ended")
	}
	u.send(2, muxFrameOpen, "b.test:443")
	second := u.flow()
	dataUntilQuiet(frames, 2)
	if !closed(first) || closed(second) {
		t.Fatal("the flow held longest did not make room")
	}
	u.send(2, muxFrameWindow, window(1<<20))
	if dataUntilQuiet(frames, 2) != 1<<20 {
		t.Fatal("the flow that was kept does not go on")
	}
}

func TestRoomForHeldFlowsFollowsTheMachine(t *testing.T) {
	files := map[string]string{}
	read := func(name string) ([]byte, error) {
		if s, ok := files[name]; ok {
			return []byte(s), nil
		}
		return nil, io.EOF
	}
	room := func() int { return roomForHeldFlows(availableMemory(read), openFileLimit(read)) }
	if got := room(); got != 42 {
		t.Fatalf("nothing readable: %d", got)
	}
	files["/proc/meminfo"] = "MemTotal:        8388608 kB\nMemFree: 1 kB\n"
	files["/sys/fs/cgroup/memory.max"] = "max\n"
	files["/proc/self/limits"] = "Limit   Soft Limit   Hard Limit   Units\nMax open files            262144               262144               files\n"
	if got := room(); got != 341 {
		t.Fatalf("8 GiB: %d", got)
	}
	files["/sys/fs/cgroup/memory.max"] = "2147483648\n"
	if got := room(); got != 85 {
		t.Fatalf("a container of 2 GiB: %d", got)
	}
	files["/proc/self/limits"] = "Max open files            256                  262144               files\n"
	if got := room(); got != 64 {
		t.Fatalf("256 descriptors: %d", got)
	}
}

// A held flow that moves again is not held any more, and one whose last piece was taken has the whole idle window from
// then on.
func TestAFlowThatMovesAgainStartsItsIdleWindowAnew(t *testing.T) {
	const idle = 400 * time.Millisecond
	var activity uint64
	var waiting atomic.Int64
	var half, abandoned atomic.Bool
	held := newHeldFlows(1)
	count := func() int {
		held.mu.Lock()
		defer held.mu.Unlock()
		return held.held
	}
	within := func(d time.Duration, ok func() bool) bool {
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if ok() {
				return true
			}
		}
		return false
	}
	stop, ended := make(chan struct{}), make(chan time.Time, 1)
	defer close(stop)
	waiting.Store(1)
	go watchNetworkExtensionRuntimeCopyTunnelIdle(&activity, idle, 0, &half, &abandoned,
		func() int { return int(waiting.Load()) }, held, "a", stop, func() { ended <- time.Now() })
	if !within(4*idle, func() bool { return count() == 1 }) {
		t.Fatal("not held after the idle window")
	}
	atomic.AddUint64(&activity, 1)
	// Another comes before its watchdog has looked: there is room now, and nothing is ended.
	other := newHeldFlow("b")
	held.hold(other, 1, func() bool { return false })
	if other.over || count() != 1 {
		t.Fatal("a flow that had moved was still in the way of another")
	}
	held.release(other)
	if !within(idle*3/4, func() bool { return count() == 0 }) {
		t.Fatal("still counted as held after it moved")
	}
	if !within(4*idle, func() bool { return count() == 1 }) {
		t.Fatal("not held again")
	}
	taken := time.Now()
	waiting.Store(0)
	select {
	case at := <-ended:
		if after := at.Sub(taken); after < idle*3/4 {
			t.Fatalf("ended %v after its last piece was taken", after)
		}
	case <-time.After(5 * idle):
		t.Fatal("an idle flow was not ended")
	}
	if count() != 0 {
		t.Fatal("still counted as held after it ended")
	}
}

// A download that was resumed is not ended to make room, although its watchdog has not looked yet, and is not counted
// against its device. It is held again if it stops again.
func TestAResumedDownloadIsNotEndedToMakeRoom(t *testing.T) {
	h := newHeldFlows(3)
	still, moved := func() bool { return false }, func() bool { return true }
	resumed, waits, other := newHeldFlow("a"), newHeldFlow("a"), newHeldFlow("b")
	var now atomic.Bool
	h.hold(resumed, 1, now.Load)
	h.hold(other, 1, still)
	h.hold(waits, 1, still)
	now.Store(true)
	next := newHeldFlow("b")
	h.hold(next, 1, still)
	for _, f := range []*heldFlow{resumed, waits, other, next} {
		if f.over {
			t.Fatal("a flow was ended although the resumed one had left room")
		}
	}
	now.Store(false)
	h.hold(resumed, 1, now.Load)
	if resumed.over || !other.over || h.held != 3 {
		t.Fatalf("held %d: not held again, or room made at the wrong flow", h.held)
	}
	h.hold(newHeldFlow("c"), 5, moved)
	if h.held != 3 {
		t.Fatalf("held %d after a flow that had already moved", h.held)
	}
}
