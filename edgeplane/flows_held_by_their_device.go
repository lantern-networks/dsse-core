package edgeplane

import (
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// A paused download is not an abandoned flow, so the idle bound of the tunnel bridge does not end it: a flow with
// something to send that its device is not taking is kept past that bound. But it holds an upstream connection and what
// has already arrived for it, and a device can leave any number of them behind. heldFlows is what bounds that.
//
// A flow is entered here once it has made no progress for the whole idle window. While there is room it stays as long as
// it likes. When there is none, room is made at the device that holds the most, beginning with the flow it has held the
// longest, so a device that piles them up loses its own and not the paused download of another.
//
// The room is a share of the memory and descriptors this Edge has, not a number of connections a device may have: a flow
// that moves is never counted.
type heldFlows struct {
	mu    sync.Mutex
	room  int
	held  int // the sum of waiting over flows
	order uint64
	flows map[*heldFlow]struct{}
}

type heldFlow struct {
	device  string
	order   uint64
	waiting int
	moved   func() bool // whether it has moved since it was entered; its own watchdog sees that only at its next look
	over    bool
	ended   chan struct{} // closed when the flow has to make room
}

func newHeldFlows(room int) *heldFlows {
	return &heldFlows{room: max(1, room), flows: map[*heldFlow]struct{}{}}
}

func newHeldFlow(device string) *heldFlow {
	return &heldFlow{device: device, ended: make(chan struct{})}
}

// hold enters f, or updates how many replies wait on it, and makes room if that is more than there is. What has moved in
// the meantime is taken out first: it is neither ended nor counted against its device.
func (h *heldFlows) hold(f *heldFlow, waiting int, moved func() bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if f.over {
		return
	}
	if _, in := h.flows[f]; !in {
		h.order++
		f.order = h.order
		h.flows[f] = struct{}{}
	}
	h.held += waiting - f.waiting
	f.waiting, f.moved = waiting, moved
	if h.held > h.room {
		for other := range h.flows {
			if other.moved() {
				h.remove(other)
			}
		}
	}
	for h.held > h.room && len(h.flows) > 0 {
		last := h.nextToEnd()
		h.remove(last)
		last.over = true
		close(last.ended)
	}
}

// release takes f out: it moves again, or it has ended.
func (h *heldFlows) release(f *heldFlow) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, in := h.flows[f]; in {
		h.remove(f)
	}
}

func (h *heldFlows) remove(f *heldFlow) {
	delete(h.flows, f)
	h.held -= f.waiting
	f.waiting = 0
}

func (h *heldFlows) nextToEnd() *heldFlow {
	byDevice := map[string]int{}
	for f := range h.flows {
		byDevice[f.device] += f.waiting
	}
	var next *heldFlow
	for f := range h.flows {
		if next == nil || byDevice[f.device] > byDevice[next.device] ||
			byDevice[f.device] == byDevice[next.device] && f.order < next.order {
			next = f
		}
	}
	return next
}

// flowsHeldByTheirDevice is this Edge's.
var flowsHeldByTheirDevice = newHeldFlows(roomForHeldFlows(availableMemory(os.ReadFile), openFileLimit(os.ReadFile)))

// heldFlowMemory is about what one held reply keeps here: the inspection pipe, and what its server had already sent. An
// HTTP/2 server has sent more; measured 5.3 MiB, and 1.4 MiB over HTTP/1.1, without what the kernel keeps for the socket.
const heldFlowMemory = 6 << 20

// roomForHeldFlows leaves three quarters of the memory and of the descriptors to everything that moves.
func roomForHeldFlows(memory, files uint64) int {
	return int(max(1, min(memory/4/heldFlowMemory, files/4, math.MaxInt32)))
}

// availableMemory is the smaller of the machine's memory and the container's limit. Where neither can be read, 1 GiB.
func availableMemory(read func(string) ([]byte, error)) uint64 {
	memory := uint64(math.MaxUint64)
	if b, err := read("/proc/meminfo"); err == nil {
		for line := range strings.Lines(string(b)) {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
				if kb, err := strconv.ParseUint(f[1], 10, 54); err == nil && kb > 0 {
					memory = kb << 10
				}
			}
		}
	}
	for _, name := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		if b, err := read(name); err == nil {
			if n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil && n > 0 {
				memory = min(memory, n)
			}
		}
	}
	if memory == math.MaxUint64 {
		return 1 << 30
	}
	return memory
}

// openFileLimit is how many descriptors this process may have. Where it cannot be read, memory alone decides.
func openFileLimit(read func(string) ([]byte, error)) uint64 {
	if b, err := read("/proc/self/limits"); err == nil {
		for line := range strings.Lines(string(b)) {
			if rest, ok := strings.CutPrefix(line, "Max open files"); ok {
				if f := strings.Fields(rest); len(f) > 0 {
					if n, err := strconv.ParseUint(f[0], 10, 64); err == nil && n > 0 {
						return n
					}
				}
			}
		}
	}
	return math.MaxUint64
}

// waitsForDevice reports how many things are waiting on conn until its device takes more.
//
// A connection says so itself, and one that wraps another passes the question on (WaitsForDevice): embedding net.Conn
// does not promote it, and a wrapper without it makes every paused download behind it look idle.
func waitsForDevice(conn any) int {
	if held, ok := conn.(interface{ WaitsForDevice() int }); ok {
		return held.WaitsForDevice()
	}
	return 0
}

// repliesBeingWritten counts the replies of an inspected HTTP/2 connection that are being written right now. A browser
// that pauses one download there keeps the connection and stops the stream, so the wait is in the write and nothing of it
// is to be seen on the flow.
type repliesBeingWritten struct{ n atomic.Int64 }

func (r *repliesBeingWritten) over(w http.ResponseWriter) http.ResponseWriter {
	return &countedReply{ResponseWriter: w, replies: r}
}

type countedReply struct {
	http.ResponseWriter
	replies *repliesBeingWritten
}

func (w *countedReply) Write(p []byte) (int, error) {
	w.replies.n.Add(1)
	defer w.replies.n.Add(-1)
	return w.ResponseWriter.Write(p)
}

func (w *countedReply) Flush() {
	w.replies.n.Add(1)
	defer w.replies.n.Add(-1)
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *countedReply) Unwrap() http.ResponseWriter { return w.ResponseWriter }
