package edgeplane

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// muxUnderTest runs a steer mux over an in-memory connection whose writes wait for the other side to read — a
// device that is not reading holds the Edge's writes exactly as a full send buffer does.
type muxUnderTest struct {
	t      *testing.T
	m      *steerMux
	device net.Conn
	opened chan *MuxVirtualConn
}

func newMuxUnderTest(t *testing.T, handle func(vc *MuxVirtualConn)) *muxUnderTest {
	t.Helper()
	edge, device := net.Pipe()
	u := &muxUnderTest{t: t, m: NewSteerMux(edge), device: device, opened: make(chan *MuxVirtualConn, 8)}
	go u.m.Run(func(_ uint32, _ string, vc *MuxVirtualConn) {
		u.opened <- vc
		handle(vc)
	})
	t.Cleanup(func() { _ = device.Close(); _ = edge.Close() })
	return u
}

func (u *muxUnderTest) send(flow uint32, typ uint8, payload string) {
	u.t.Helper()
	var hdr [muxHeaderLen]byte
	binary.BigEndian.PutUint32(hdr[0:4], flow)
	hdr[4] = typ
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))
	_ = u.device.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := u.device.Write(append(hdr[:], payload...)); err != nil {
		u.t.Fatalf("device write: %v", err)
	}
}

func (u *muxUnderTest) flow() *MuxVirtualConn {
	u.t.Helper()
	select {
	case vc := <-u.opened:
		return vc
	case <-time.After(2 * time.Second):
		u.t.Fatal("the flow was never opened")
		return nil
	}
}

// frames reads what the Edge sends the device until the deadline, and returns the frames by flow and type.
func (u *muxUnderTest) frames(d time.Duration) map[uint32][]uint8 {
	got := map[uint32][]uint8{}
	_ = u.device.SetReadDeadline(time.Now().Add(d))
	for {
		var hdr [muxHeaderLen]byte
		if _, err := io.ReadFull(u.device, hdr[:]); err != nil {
			return got
		}
		if _, err := io.CopyN(io.Discard, u.device, int64(binary.BigEndian.Uint32(hdr[5:9]))); err != nil {
			return got
		}
		id := binary.BigEndian.Uint32(hdr[0:4])
		got[id] = append(got[id], hdr[4])
	}
}

func endWithin(t *testing.T, m *steerMux, d time.Duration) int {
	t.Helper()
	done := make(chan int, 1)
	go func() { done <- m.EndFlows() }()
	select {
	case n := <-done:
		return n
	case <-time.After(d):
		t.Fatal("ending the flows waited on the device: the block that asked for it, and the next one, wait with it")
		return 0
	}
}

// A device that is not reading: every flow is ended at once and the caller is not held.
func TestEndingFlowsDoesNotWaitForADeviceThatIsNotReading(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	u := newMuxUnderTest(t, func(vc *MuxVirtualConn) { <-release })
	u.send(1, muxFrameOpen, "a.example:443")
	u.send(2, muxFrameOpen, "b.example:443")
	first, second := u.flow(), u.flow()

	if n := endWithin(t, u.m, time.Second); n != 2 { // the device reads nothing
		t.Fatalf("ended %d flows, want 2", n)
	}
	for _, vc := range []*MuxVirtualConn{first, second} {
		select {
		case <-vc.Ended():
		default:
			t.Fatal("a flow's handler was not told it was ended")
		}
		wrote := make(chan error, 1)
		go func() { _, err := vc.Write([]byte("more of the transfer")); wrote <- err }()
		select {
		case err := <-wrote:
			if err == nil {
				t.Fatal("a write to an ended flow was accepted")
			}
		case <-time.After(time.Second):
			t.Fatal("a write to an ended flow waited on the device instead of being refused")
		}
	}
	// What the device sends on a flow after the end goes nowhere.
	u.send(2, muxFrameData, "sent after the block")
	read := make(chan int, 1)
	go func() { n, _ := second.Read(make([]byte, 64)); read <- n }()
	select {
	case n := <-read:
		if n != 0 {
			t.Fatalf("%d bytes the device sent after the block were handed to the flow's handler", n)
		}
	case <-time.After(time.Second):
		t.Fatal("a read on an ended flow did not return")
	}
	// The device is told once it reads, and the connection is still there.
	got := u.frames(500 * time.Millisecond)
	if len(got[1]) != 1 || got[1][0] != muxFrameClose || len(got[2]) != 1 || got[2][0] != muxFrameClose {
		t.Fatalf("the device was told %v, want one close for each flow", got)
	}
	u.send(3, muxFrameOpen, "c.example:443")
	u.flow()
}

// The device has finished sending and waits for the reply; the handler is still relaying. That flow is ended too.
func TestAFlowTheDeviceFinishedSendingOnIsStillEndedWhileItsReplyIsOwed(t *testing.T) {
	var reply sync.WaitGroup
	reply.Add(1)
	replied := make(chan error, 1)
	u := newMuxUnderTest(t, func(vc *MuxVirtualConn) {
		_, _ = io.ReadAll(vc) // the request, to the device's close
		reply.Wait()          // the upstream takes its time
		_, err := vc.Write([]byte("the reply"))
		replied <- err
	})
	u.send(7, muxFrameOpen, "files.example:443")
	vc := u.flow()
	u.send(7, muxFrameData, "GET /secret")
	u.send(7, muxFrameClose, "")
	deadline := time.Now().Add(2 * time.Second)
	for u.m.lookup(7) != nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	if n := endWithin(t, u.m, time.Second); n != 1 {
		t.Fatalf("the block ended %d flows: a flow whose reply is still being relayed is not among them", n)
	}
	select {
	case <-vc.Ended():
	default:
		t.Fatal("the handler relaying the reply was not told")
	}
	reply.Done()
	if err := <-replied; err == nil {
		t.Fatal("the reply was written to the device after the block")
	}
	if got := u.frames(300 * time.Millisecond); len(got[7]) != 0 {
		t.Fatalf("the device received %v on the blocked flow", got[7])
	}
}

// Without a block, a device that finished sending still gets its reply: the half-close is not an end.
func TestADeviceThatFinishedSendingStillGetsItsReply(t *testing.T) {
	u := newMuxUnderTest(t, func(vc *MuxVirtualConn) {
		_, _ = io.ReadAll(vc)
		_, _ = vc.Write([]byte("the reply"))
	})
	u.send(7, muxFrameOpen, "files.example:443")
	u.flow()
	u.send(7, muxFrameData, "GET /")
	u.send(7, muxFrameClose, "")
	if got := u.frames(time.Second); len(got[7]) == 0 || got[7][0] != muxFrameData {
		t.Fatalf("the reply did not reach the device: %v", got)
	}
}

// What the device sent before the block and the handler had not taken yet is dropped, not forwarded afterwards.
func TestWhatWasNotYetForwardedIsDroppedWhenTheFlowIsEnded(t *testing.T) {
	start := make(chan struct{})
	forwarded := make(chan int, 1)
	u := newMuxUnderTest(t, func(vc *MuxVirtualConn) {
		<-start // waiting for its upstream connection
		buf := make([]byte, 64)
		n, _ := vc.Read(buf)
		forwarded <- n
	})
	u.send(4, muxFrameOpen, "upload.example:443")
	u.flow()
	u.send(4, muxFrameData, "held until the upstream is ready")
	time.Sleep(50 * time.Millisecond)
	if n := endWithin(t, u.m, time.Second); n != 1 {
		t.Fatalf("ended %d", n)
	}
	close(start)
	if n := <-forwarded; n != 0 {
		t.Fatalf("%d bytes held from before the block were forwarded after it", n)
	}
}

// The tunnel itself ends — its certificate ended and the door closed it. A request the device had finished
// sending, still waiting inside the Edge, is told, and is not carried out afterwards.
func TestTheTunnelEndingEndsAFlowWhoseReplyIsStillOwed(t *testing.T) {
	waiting := make(chan struct{})
	told := make(chan bool, 1)
	edge, device := net.Pipe()
	m := NewSteerMux(edge)
	ran := make(chan struct{})
	go func() {
		m.Run(func(_ uint32, _ string, vc *MuxVirtualConn) {
			_, _ = io.ReadAll(vc) // the request, to the device's close
			close(waiting)        // now waiting on its audit record
			select {
			case <-vc.Ended():
				told <- true
			case <-time.After(2 * time.Second):
				told <- false
			}
		})
		close(ran)
	}()
	u := &muxUnderTest{t: t, m: m, device: device}
	u.send(7, muxFrameOpen, "app.example:443")
	u.send(7, muxFrameData, "POST /transfer")
	u.send(7, muxFrameClose, "")
	<-waiting
	_ = edge.Close() // the door closes the connection when the certificate it was made with ends
	if !<-told {
		t.Fatal("the tunnel ended and the flow still waiting inside the Edge was not told: its request goes to its destination afterwards")
	}
	<-ran
}

// The tunnel is ended from outside while its reader is not reading the socket: one flow's buffer is full (a slow
// upload) and the reader waits there. Every flow is told at once, the reader is woken, and nothing is started
// afterwards.
func TestEndingTheTunnelDoesNotWaitForAReaderHeldByAFullBuffer(t *testing.T) {
	told := make(chan uint32, 4)
	edge, device := net.Pipe()
	m := NewSteerMux(edge)
	ran := make(chan struct{})
	started := make(chan uint32, 4)
	go func() {
		m.Run(func(id uint32, _ string, vc *MuxVirtualConn) {
			started <- id
			<-vc.Ended() // neither flow reads: 1 is the slow upload, 2 waits on its audit record
			told <- id
		})
		close(ran)
	}()
	t.Cleanup(func() { _ = device.Close() })
	u := &muxUnderTest{t: t, m: m, device: device}
	u.send(1, muxFrameOpen, "upload.example:443")
	u.send(2, muxFrameOpen, "app.example:443")
	<-started
	<-started
	// More than the flow's buffer holds: the reader takes what fits and then waits for room, not on the socket.
	go func() {
		chunk := make([]byte, 256*1024)
		for i := 0; i < 8; i++ {
			var hdr [muxHeaderLen]byte
			binary.BigEndian.PutUint32(hdr[0:4], 1)
			hdr[4] = muxFrameData
			binary.BigEndian.PutUint32(hdr[5:9], uint32(len(chunk)))
			if _, err := device.Write(append(hdr[:], chunk...)); err != nil {
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond) // the reader is now waiting in flow 1's buffer

	done := make(chan struct{})
	go func() { m.End(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ending the tunnel waited")
	}
	for i := 0; i < 2; i++ {
		select {
		case <-told:
		case <-time.After(time.Second):
			t.Fatal("a flow was not told the tunnel ended while the reader waited on a full buffer: its request goes on")
		}
	}
	select {
	case <-ran:
	case <-time.After(time.Second):
		t.Fatal("the reader was not woken by the tunnel's end")
	}
	m.End() // again: nothing to do, and nothing breaks
}

// A flow whose OPEN was already past the socket when the tunnel ended is not started.
func TestNoFlowIsStartedOnATunnelThatHasEnded(t *testing.T) {
	edge, device := net.Pipe()
	t.Cleanup(func() { _ = device.Close() })
	m := NewSteerMux(edge)
	m.flowsMu.Lock()
	m.over = true // ended, with the reader still to see a frame it had in hand
	m.flowsMu.Unlock()
	startedAfter := make(chan struct{}, 1)
	go m.Run(func(uint32, string, *MuxVirtualConn) { startedAfter <- struct{}{} })
	u := &muxUnderTest{t: t, m: m, device: device}
	u.send(5, muxFrameOpen, "late.example:443")
	select {
	case <-startedAfter:
		t.Fatal("a flow was started on a tunnel that had ended")
	case <-time.After(300 * time.Millisecond):
	}
}
