package main

import (
	"bufio"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// ★ 2026-12-07 (Edge change from the fifth review): when an administrator blocks a device, every Edge that holds
// one of its mux connections closes ALL the flows on it with CLOSE frames, and keeps the connection. On this
// side that must end the flows and nothing else: the connection stays up and the region selector is not told
// the transport was lost. The fail-open circuit is fed only by muxUnreachable (a flow that could not be opened
// at all) and the DNS proxy's transport errors, and the CLOSE branch of readLoop reaches neither — so a
// fail-open device does not take the block as an outage and send its traffic direct.
func TestABlockThatClosesEveryFlowIsNotATransportFailure(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	signals := make(chan struct{}, 1)
	current := &activeEndpoint{}
	active := &atomic.Pointer[activeEndpoint]{}
	active.Store(current)
	m := &steerMuxClient{conn: client, dead: make(chan struct{}), flows: map[uint32]*muxFlowConn{},
		endpoint: current, active: active, transportFailure: signals}
	const n = 8
	var flows []*muxFlowConn
	for id := uint32(1); id <= n; id++ {
		fc := &muxFlowConn{flowID: id, mux: m, inbound: newMuxPipe(muxFlowBufCap), openedAt: time.Now()}
		m.flows[id] = fc
		flows = append(flows, fc)
	}
	done := make(chan struct{})
	go func() { m.readLoop(bufio.NewReader(client)); close(done) }()
	for id := uint32(1); id <= n; id++ {
		var hdr [muxHeaderLen]byte
		binary.BigEndian.PutUint32(hdr[:4], id)
		hdr[4] = muxFrameClose
		if _, err := server.Write(hdr[:]); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for _, fc := range flows {
		for !fc.edgeClosed.Load() {
			if time.Now().After(deadline) {
				t.Fatalf("flow %d was not closed by the Edge's CLOSE", fc.flowID)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !m.healthy() {
		t.Fatal("closing every flow tore the mux connection down; the Edge keeps it")
	}
	select {
	case <-signals:
		t.Fatal("closing every flow was reported as a transport loss; the region selector would switch entrances")
	case <-done:
		t.Fatal("the read loop ended on flow CLOSEs")
	default:
	}

	m.teardown()
	<-done
}
