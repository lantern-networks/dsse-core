package edgeplane

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lantern-networks/dsse-core/runtimequota"
)

// The bridge between a device's flow and the connection opened for it.
//
// The dialer already routes the flow: for an intercepted SNI it returns the
// in-process pipe whose other end runs serve() (tls.Server + decrypt + forward);
// for a bypassed flow it returns a raw connection to the real upstream. The same
// bridge therefore serves both the decrypt and bypass paths, with two independent
// copy loops so bytes flow in both directions at once. Its caller is CONNECT
// /steer-mux, after the flow has been judged.

// The idle safety net: a flow with no bytes in EITHER direction for this long is
// torn down. One direction going quiet while the other still carries is not idle,
// and a flow with data waiting for the device's application to read it is kept
// while there is room for it: flows_held_by_their_device.go.
//
// It is resource protection, not a performance quota. The Windows agent does not
// tell the Edge when its application closes a connection (its mux has no
// half-close frame), and macOS flows were observed to stay open as well, so a
// flow the application abandoned stays open until the destination closes it, and
// many destinations never do. Without this bound the
// flows pile up on every Edge and endpoint without limit: on 2026-10-30, with the
// default unset, two Edges held about 1,200 open flows from two endpoints after
// 90 minutes and gained about 70 more every 3 minutes, while the Windows agent
// accumulated CLOSE_WAIT sockets. The 2026-10-18 change that made performance
// quotas opt-in had removed this default by classifying it as one.
//
// 180 s is the value it had before that change: generous enough that SSE and
// long-poll normally carry something inside it. A connection that is idle in both
// directions for longer (an interactive SSH session without keepalives) is closed.
// DSSE_NE_TUNNEL_IDLE_TIMEOUT_SECONDS sets another value; an explicit 0 disables
// the safety net and accepts the unbounded growth described above.
const networkExtensionRuntimeCopyTunnelDefaultIdle = 180 * time.Second

var networkExtensionRuntimeCopyTunnelIdleTimeout = resolveNetworkExtensionRuntimeCopyTunnelIdleTimeout()

func resolveNetworkExtensionRuntimeCopyTunnelIdleTimeout() time.Duration {
	return runtimequota.SecondsDefault("DSSE_NE_TUNNEL_IDLE_TIMEOUT_SECONDS", networkExtensionRuntimeCopyTunnelDefaultIdle)
}

// net/http may already have read tunnel bytes with the request headers. Hijack
// transfers ownership of that buffered input too; reading only the raw socket
// loses the first bytes of the tunneled protocol.
func preserveBufferedTunnelInput(conn net.Conn, reader *bufio.Reader) (net.Conn, error) {
	if reader == nil || reader.Buffered() == 0 {
		return conn, nil
	}
	prefix := make([]byte, reader.Buffered())
	if _, err := io.ReadFull(reader, prefix); err != nil {
		return conn, err
	}
	return &NetworkExtensionLabTLSPrefixedConn{Conn: conn, Prefix: prefix}, nil
}

// BridgeNetworkExtensionRuntimeCopyTunnel copies bytes in both directions
// concurrently. When one direction reaches EOF it half-closes only the write
// side of the peer (CloseWrite), so the still-active reverse direction keeps
// flowing instead of being cut. This preserves long-lived/bidirectional flows
// (a finished request body while the response still streams, SSH, etc.). The
// flow is fully torn down only once BOTH directions have ended. Connections
// that do not support CloseWrite (e.g. the in-process decrypt pipe) fall back
// to a full close, matching the prior HTTP/1.1 Connection: close semantics.
func BridgeNetworkExtensionRuntimeCopyTunnel(ctx context.Context, clientConn io.ReadWriteCloser, upstreamConn io.ReadWriteCloser) {
	bridgeNetworkExtensionRuntimeCopyTunnelWithIdleTimeout(ctx, clientConn, upstreamConn, networkExtensionRuntimeCopyTunnelIdleTimeout)
}

func bridgeNetworkExtensionRuntimeCopyTunnelWithIdleTimeout(ctx context.Context, clientConn io.ReadWriteCloser, upstreamConn io.ReadWriteCloser, idleTimeout time.Duration) {
	BridgeNetworkExtensionRuntimeCopyTunnelWithIdleAndLinger(ctx, clientConn, upstreamConn, idleTimeout, networkExtensionRuntimeCopyTunnelHalfCloseLinger(idleTimeout))
}

// BridgeNetworkExtensionRuntimeCopyTunnelWithIdleAndLinger bridges two conns with an EXPLICIT full-window idle and
// half-close linger, so the two can be set independently. An interactive East-West flow (ssh) passes idleTimeout=0
// (the full-duplex idle window is UNLIMITED — a live session at a prompt is never reaped) together with a finite
// halfCloseLinger (an ABANDONED half-closed flow is still reclaimed — the leak countermeasure is preserved). The
// default callers retain the former 180-second idle window's 22.5-second cleanup
// independently of the healthy full-duplex idle setting.
func BridgeNetworkExtensionRuntimeCopyTunnelWithIdleAndLinger(ctx context.Context, clientConn io.ReadWriteCloser, upstreamConn io.ReadWriteCloser, idleTimeout, halfCloseLinger time.Duration) {
	// ★★ COUNTED HERE BECAUSE HERE IS WHERE EVERY PATH MEETS (2026-08-18). The first version of these counters
	// sat in the runtime-copy HTTP handler, which is ONE of three entry points — steer.go bridges directly for
	// both the ordinary and the interactive (unlimited-idle) case. The declared-posture check caught it within
	// the hour: reaped_idle_total read 8 while started_total read 0, which is not a ratio, it is a counter that
	// is not wired. That is the exact failure the posture file exists to prevent — a zero passing as "nothing
	// happened" when it means "not measured".
	CountNetworkExtensionTunnelStarted()
	defer CountNetworkExtensionTunnelCompleted()
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = clientConn.Close()
			_ = upstreamConn.Close()
		})
	}
	stopContext := context.AfterFunc(ctx, closeBoth)
	defer stopContext()
	// An activity counter incremented by reads in both directions; the watchdog uses it to find an idle flow.
	var activity uint64
	// Whether one direction has finished (half-closed). For the log.
	var halfClosed atomic.Bool
	// ★ Was the half-close an ABANDONMENT: true only when the direction that finished closed without carrying
	// a single byte. Only then is the remaining direction reaped with a short linger — a connection pool's
	// miss, a Happy-Eyeballs loser, a closed tab.
	//
	// A flow that SENT a request and then half-closed is not abandoned, it is waiting for a reply, and it
	// keeps the full window. Otherwise a reply that takes a moment to generate, or whose first bytes are
	// delayed through egress — an AI chat, say — is reaped before its response begins. That regression is
	// exactly what introducing the linger caused.
	var abandonedHalfClose atomic.Bool
	done := make(chan struct{}, 2)
	copyHalf := func(dst io.ReadWriteCloser, src io.ReadWriteCloser, direction string) {
		n, err := copyNetworkExtensionRuntimeCopyTunnelTrackingActivity(dst, src, &activity)
		if err != nil && ctx.Err() == nil {
			// Per-flow copy end with a non-EOF category (often a benign peer reset). Diagnostic wire detail —
			// bring it under the same hot-path/DEBUG gate as the EOF sibling so it stops escaping to steady-state
			// stderr (docs/logging_what_to_log_design.md).
			NetworkExtensionHotPathLog("network_extension_runtime_copy_tunnel copy ended direction=%s bytes=%d category=%s", direction, n, NetworkExtensionLabTLSErrorCategory(err))
		} else {
			NetworkExtensionHotPathLog("network_extension_runtime_copy_tunnel copy ended direction=%s bytes=%d category=eof", direction, n)
		}
		// EOF one way: half-close only dst's write side, so the stream in the other direction stays alive.
		// Where CloseWrite is not available — an in-process pipe — this falls back to closing both.
		if halfCloseWriteSide(dst) {
			halfClosed.Store(true)
			if n == 0 {
				// This direction closed without carrying anything: an abandoned client, so the remaining
				// direction may be reaped with the short linger. Had it carried bytes — a half-close after
				// sending a request — a reply may still be coming the other way, and it keeps the full
				// window.
				abandonedHalfClose.Store(true)
			}
		} else {
			closeBoth()
		}
		done <- struct{}{}
	}
	stopWatchdog := make(chan struct{})
	// Run the watchdog when EITHER window is armed. idleTimeout=0 with a finite linger (interactive ssh) means:
	// never reap a live full-duplex idle flow, but still reclaim it once it half-closes WITHOUT having sent
	// anything (abandoned client).
	if idleTimeout > 0 || halfCloseLinger > 0 {
		go watchNetworkExtensionRuntimeCopyTunnelIdle(&activity, idleTimeout, halfCloseLinger, &halfClosed, &abandonedHalfClose,
			func() int { return max(waitsForDevice(clientConn), waitsForDevice(upstreamConn)) },
			flowsHeldByTheirDevice, FlowTenantFromContext(ctx)+"/"+TransportDeviceFromContext(ctx), stopWatchdog, closeBoth)
	}
	// downstream_to_upstream is browser to upstream (the request); upstream_to_downstream is upstream to
	// browser (the response).
	go copyHalf(clientConn, upstreamConn, "upstream_to_downstream")
	go copyHalf(upstreamConn, clientConn, "downstream_to_upstream")
	<-done
	<-done
	close(stopWatchdog)
	closeBoth()
}

// steerRelayBufferPool reuses the 32 KiB relay buffers so each steer flow (2 directions) does not
// allocate fresh buffers per bridge, cutting GC pressure under many concurrent clients.
// Stores *[]byte (not []byte) so Put does not box/allocate a slice header.
var steerRelayBufferPool = sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}

// copyNetworkExtensionRuntimeCopyTunnelTrackingActivity is io.Copy, except that every successful read
// increments the activity counter so the idle watchdog sees progress. EOF counts as success.
func copyNetworkExtensionRuntimeCopyTunnelTrackingActivity(dst io.Writer, src io.Reader, activity *uint64) (int64, error) {
	bufp := steerRelayBufferPool.Get().(*[]byte)
	defer steerRelayBufferPool.Put(bufp)
	buf := *bufp
	var total int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			atomic.AddUint64(activity, 1)
			written, writeErr := dst.Write(buf[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return total, nil
			}
			return total, readErr
		}
	}
}

// networkExtensionRuntimeCopyTunnelHalfCloseLinger is the short idle window applied to the direction that
// remains after the other has half-closed. A flow whose remaining direction then makes no progress is not a
// legitimately idle interactive connection; it is a nearly-abandoned client — a Happy-Eyeballs loser, a closed
// tab. Reaping it at about idleTimeout/8 rather than the full window bounds the accumulation of half-dead
// bridges, which is a goroutine and heap leak and shows up as GC CPU. Any progress resets the idle clock, so a
// flow streaming a response after its request completed — a large download — is not cut.
func networkExtensionRuntimeCopyTunnelHalfCloseLinger(_ time.Duration) time.Duration {
	const name = "DSSE_NE_ABANDONED_HALF_CLOSE_LINGER_MILLISECONDS"
	if strings.TrimSpace(os.Getenv(name)) == "" {
		return 22500 * time.Millisecond
	}
	return runtimequota.Milliseconds(name)
}

// watchNetworkExtensionRuntimeCopyTunnelIdle samples the activity counter at a fine interval and tears the
// flow down when it passes the applicable window without progress. That window is idleTimeout normally, and
// the shorter halfCloseLinger once one direction has finished. Progress — bytes in either direction — resets
// it, so a streaming response or a keepalive is not cut. The previous implementation took effectively twice
// idleTimeout for a flow that went idle after making progress, because of how last was initialised; this one
// accumulates the idle time and reaps at one window.
func watchNetworkExtensionRuntimeCopyTunnelIdle(activity *uint64, idleTimeout, halfCloseLinger time.Duration, halfClosed, abandonedHalfClose *atomic.Bool, waiting func() int, held *heldFlows, device string, stop <-chan struct{}, onIdle func()) {
	// Poll finely enough for the smallest armed window. idleTimeout=0 means the full window is unlimited, so poll
	// off the linger instead (the only window that can fire).
	poll := idleTimeout / 4
	if halfCloseLinger > 0 && (poll <= 0 || halfCloseLinger/4 < poll) {
		poll = halfCloseLinger / 4
	}
	if poll <= 0 {
		poll = time.Millisecond
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	last := atomic.LoadUint64(activity)
	var idle time.Duration
	flow, waited := newHeldFlow(device), false
	defer held.release(flow)
	for {
		select {
		case <-stop:
			return
		case <-flow.ended:
			neTunnelsReaped.Add(1)
			log.Printf("network_extension_runtime_copy_tunnel progress=tunnel_held_reclaimed device=%q room=%d", device, held.room)
			onIdle()
			return
		case <-ticker.C:
			current := atomic.LoadUint64(activity)
			waits := waiting()
			if current != last || waited && waits == 0 {
				last, waited = current, waits > 0
				idle = 0
				held.release(flow)
				continue
			}
			waited = waits > 0
			idle += poll
			// window=0 means the full-duplex idle window is UNLIMITED (interactive ssh): never reap while both
			// directions are open. The short linger applies ONLY to an ABANDONED half-close — a direction that
			// closed WITHOUT sending anything (a connection-pool miss, a Happy-Eyeballs loser, a closed tab). A
			// half-close that carried bytes is a request awaiting its reply, so it keeps the full window: the
			// reply may not begin within the linger (a slow model, or egress latency on an AI-chat stream). This
			// is the #28 regression fix — the 2026-07-10 linger reaped those reply-pending flows.
			window := idleTimeout
			if abandonedHalfClose != nil && abandonedHalfClose.Load() && halfCloseLinger > 0 && (window == 0 || halfCloseLinger < window) {
				window = halfCloseLinger
			}
			if window > 0 && idle >= window && waited {
				seen := last
				held.hold(flow, waits, func() bool { return atomic.LoadUint64(activity) != seen || waiting() == 0 })
				continue
			}
			if window > 0 && idle >= window {
				neTunnelsReaped.Add(1)
				log.Printf("network_extension_runtime_copy_tunnel progress=tunnel_idle_timeout half_closed=%t abandoned=%t",
					halfClosed != nil && halfClosed.Load(), abandonedHalfClose != nil && abandonedHalfClose.Load())
				onIdle()
				return
			}
		}
	}
}

// halfCloseWriteSide half-closes the write side (sending EOF) when conn has CloseWrite, and returns true. It
// returns false when it does not, and the caller falls back to closing both directions. A conn that wraps another
// has the method whatever it wraps, and says errors.ErrUnsupported when that one has none: a flow of a device's tunnel
// is such a one. Taken for done, the end of what the server sends would never reach the application.
func halfCloseWriteSide(conn io.ReadWriteCloser) bool {
	if writeCloser, ok := conn.(interface{ CloseWrite() error }); ok {
		return !errors.Is(writeCloser.CloseWrite(), errors.ErrUnsupported)
	}
	return false
}
