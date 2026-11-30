package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/tunnel"
)

// Measured 2026-11-18: the tunnel worker waited two minutes at a door without power while the connector's door
// was already another one.
func TestATunnelDialIsGivenUpWhenTheDoorChanges(t *testing.T) {
	mute := mutePort(t) // accepts and never answers the handshake
	doors := parseConnectorEndpoints("a=" + mute + ";b=https://b.example")
	selected := doors.selection()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stillTheDoor, stop := doors.whileSelected(ctx, selected)
	defer stop()
	dialCtx, done := tunnelDialContext(context.WithValue(ctx, tunnelDialOnlyWhileKey{}, stillTheDoor))
	defer done()
	result := make(chan error, 1)
	began := time.Now()
	go func() {
		_, err := tunnel.DialTLS(dialCtx, "wss"+mute[len("https"):]+"/connectors/x/tunnel", nil, nil)
		result <- err
	}()
	time.Sleep(100 * time.Millisecond)
	doors.advance(errors.New("the heartbeat gave up on this door"))
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a dial to a door that never answers succeeded")
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("the dial was given up %s after the door changed, want at once", took)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dial went on at a door that was no longer the connector's")
	}
}

func TestATunnelDialHasAnEndOfItsOwn(t *testing.T) {
	dialCtx, done := tunnelDialContext(context.Background())
	defer done()
	deadline, ok := dialCtx.Deadline()
	if !ok || time.Until(deadline) > connectorTunnelDialWithin || time.Until(deadline) < connectorTunnelDialWithin-time.Second {
		t.Fatalf("a dial is not bounded by connectorTunnelDialWithin: deadline %v, set %v", deadline, ok)
	}
}

// Ending the dial's context after the dial has returned must not end what the dial produced.
func TestTheDoorStayingTheDoorDoesNotEndTheWatchedContext(t *testing.T) {
	doors := parseConnectorEndpoints("a=https://a.example;b=https://b.example")
	stillTheDoor, stop := doors.whileSelected(context.Background(), doors.selection())
	defer stop()
	select {
	case <-stillTheDoor.Done():
		t.Fatal("the context ended although the door did not change")
	case <-time.After(500 * time.Millisecond):
	}
	doors.advance(errors.New("moved"))
	select {
	case <-stillTheDoor.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the context did not end when the door changed")
	}
}
