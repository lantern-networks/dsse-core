package main

import (
	"context"
	"time"
)

// a_tunnel_dial_does_not_outlive_its_door.go — a tunnel that is still being dialled is given up when the door
// it is being dialled at is no longer the connector's door, and after a time no door needs.
//
// ★★ THE CONNECTOR HAD DECIDED WHERE TO GO AND WAS STILL WAITING AT THE DOOR IT HAD LEFT (measured 2026-11-18,
// two of three regions without power). The heartbeat left the first lost door after eight seconds and passed
// the second in two. The tunnel worker had begun dialling the second the moment the first was left, and that
// dial had no end of its own: a machine without power answers nothing, and the operating system waits about
// two minutes before saying so. For those two minutes the connector's door was the one region still running
// and nothing was connected to it.
//
// An established tunnel is not touched by this. Only the dial — the TCP connection, the TLS handshake and the
// upgrade — is bound to the door staying the door, and to connectorTunnelDialWithin.

// connectorTunnelDialWithin is how long one dial may take. It is the door's own machine answering, plus the
// Edge behind it admitting the connector; a dial that has not finished in this time is started again, at
// whatever the door then is.
const connectorTunnelDialWithin = 15 * time.Second

type tunnelDialOnlyWhileKey struct{}

// tunnelDialContext is the context for one dial: the caller's, ended as well when the time is up or when the
// door the dial is for stops being the connector's door. The second return releases what it holds; calling it
// after the dial has returned does not touch the tunnel.
func tunnelDialContext(ctx context.Context) (context.Context, func()) {
	dialCtx, cancel := context.WithTimeout(ctx, connectorTunnelDialWithin)
	stillTheDoor, _ := ctx.Value(tunnelDialOnlyWhileKey{}).(context.Context)
	if stillTheDoor == nil {
		return dialCtx, cancel
	}
	stop := context.AfterFunc(stillTheDoor, cancel)
	return dialCtx, func() { stop(); cancel() }
}

// whileSelected returns a context that ends when selected stops being this connector's door (or when ctx
// ends), and a function that stops the watching.
func (e *connectorEndpoints) whileSelected(ctx context.Context, selected connectorDoorSelection) (context.Context, func()) {
	watched, cancel := context.WithCancel(ctx)
	go func() {
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-watched.Done():
				return
			case <-tick.C:
				if e.selection() != selected {
					cancel()
					return
				}
			}
		}
	}()
	return watched, cancel
}
