package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A listener that accepts connections and never says anything: what a machine that lost power looks like to a
// peer whose packets are simply not answered, as closely as a test on one host can have it.
func mutePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	return "https://" + l.Addr().String()
}

func heartbeatLoop(t *testing.T, doors *connectorEndpoints, send func(string) error, silent func(context.Context, string) bool) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runConnectorHeartbeats(ctx, doors, send, func() {}, 10*time.Millisecond, silent)
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("the heartbeat loop did not stop")
		}
	}
}

var errNoAnswer = errors.New("dial tcp 192.0.2.1:443: i/o timeout")

// Measured 2026-11-17: 16 to 18 seconds from the door's machine losing power to the connector leaving it, all
// of them with every private application behind the connector unreachable from every region.
func TestADoorThatCompletesNoConnectionIsLeftAfterOneHeartbeat(t *testing.T) {
	doors := parseConnectorEndpoints("a=https://a.example;b=https://b.example")
	var sentToA atomic.Int64
	stop := heartbeatLoop(t, doors, func(at string) error {
		if at == "https://a.example" {
			sentToA.Add(1)
			return errNoAnswer
		}
		return nil
	}, func(_ context.Context, door string) bool { return door == "https://a.example" })
	defer stop()
	deadline := time.Now().Add(2 * time.Second)
	for doors.current() != "https://b.example" && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if doors.current() != "https://b.example" {
		t.Fatal("the connector never left a door that completes no connection")
	}
	if n := sentToA.Load(); n != 1 {
		t.Errorf("%d heartbeats were spent on the silent door before leaving it, want 1", n)
	}
}

// The reason three heartbeats exist: a door that is alive and answers late — its Edge is waiting for the shared
// database — must not send every connector to another region on its first late answer.
func TestADoorThatIsAliveStillGetsItsThreeHeartbeats(t *testing.T) {
	doors := parseConnectorEndpoints("a=https://a.example;b=https://b.example")
	var sentToA, asked atomic.Int64
	stop := heartbeatLoop(t, doors, func(at string) error {
		if at == "https://a.example" {
			sentToA.Add(1)
			return errNoAnswer
		}
		return nil
	}, func(context.Context, string) bool { asked.Add(1); return false })
	defer stop()
	deadline := time.Now().Add(2 * time.Second)
	for doors.current() != "https://b.example" && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if doors.current() != "https://b.example" {
		t.Fatal("three failed heartbeats no longer move the connector")
	}
	if n := sentToA.Load(); n != 3 {
		t.Errorf("the connector left a door that completes connections after %d failed heartbeats, want 3", n)
	}
	if asked.Load() == 0 {
		t.Error("the door was never asked whether it completes a connection")
	}
}

// A heartbeat the door answered with a refusal is not about reachability, and the door is not asked.
func TestARefusedHeartbeatDoesNotAskWhetherTheDoorIsSilent(t *testing.T) {
	doors := parseConnectorEndpoints("a=https://a.example;b=https://b.example")
	var asked atomic.Int64
	stop := heartbeatLoop(t, doors, func(string) error { return errors.New("HTTP 401: unknown connector") },
		func(context.Context, string) bool { asked.Add(1); return true })
	time.Sleep(80 * time.Millisecond)
	stop()
	if asked.Load() != 0 || doors.current() != "https://a.example" {
		t.Errorf("a refusal was treated as silence: asked %d times, now at %s", asked.Load(), doors.current())
	}
}

// Measured the same day with two of three regions without power: the door tried next was dead as well and cost
// another fifteen seconds.
func TestTheNextDoorIsNotWaitedAtWhenItIsSilentToo(t *testing.T) {
	doors := parseConnectorEndpoints("a=https://a.example;b=https://b.example;c=https://c.example")
	var sentToB atomic.Int64
	stop := heartbeatLoop(t, doors, func(at string) error {
		switch at {
		case "https://a.example":
			return errNoAnswer
		case "https://b.example":
			sentToB.Add(1)
			return errNoAnswer
		}
		return nil
	}, func(_ context.Context, door string) bool { return door != "https://c.example" })
	defer stop()
	deadline := time.Now().Add(2 * time.Second)
	for doors.current() != "https://c.example" && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if doors.current() != "https://c.example" {
		t.Fatalf("the connector is at %s, want the one door that answers", doors.current())
	}
	if n := sentToB.Load(); n != 0 {
		t.Errorf("%d heartbeats were spent on a second silent door", n)
	}
}

func TestWhatCountsAsADoorThatCompletesNoConnection(t *testing.T) {
	ctx := context.Background()
	alive := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer alive.Close()
	trusting := alive.Client().Transport.(*http.Transport).TLSClientConfig
	if doorCompletesNoConnection(ctx, alive.URL, trusting, time.Second) {
		t.Error("a door that completed the handshake was called silent")
	}
	// It answered, and this connector does not believe its certificate: something is there.
	if doorCompletesNoConnection(ctx, alive.URL, &tls.Config{MinVersion: tls.VersionTLS12}, time.Second) {
		t.Error("a door whose certificate is not trusted was called silent; its machine is not gone")
	}
	began := time.Now()
	if !doorCompletesNoConnection(ctx, mutePort(t), trusting, 150*time.Millisecond) {
		t.Error("a door that accepts and says nothing was not called silent")
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("deciding took %s, want about the 150ms it was given", took)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := "https://" + closed.Addr().String()
	closed.Close()
	if !doorCompletesNoConnection(ctx, address, trusting, time.Second) {
		t.Error("a door that refuses the connection was not called silent")
	}
	if doorCompletesNoConnection(ctx, "::not a url::", trusting, time.Second) {
		t.Error("an address that cannot be read was called silent")
	}
}

// Found in review. A door that is running and refuses this connector's certificate has answered. Over TLS 1.2
// the refusal arrives as a network error wrapping the alert, which no list of error types caught, and the
// connector left a living door at once.
func TestADoorThatRefusesTheConnectorHasAnswered(t *testing.T) {
	ctx := context.Background()
	for name, version := range map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13} {
		door := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		door.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: version, MaxVersion: version}
		door.StartTLS()
		trusting := door.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		trusting.MinVersion, trusting.MaxVersion = version, version
		if doorCompletesNoConnection(ctx, door.URL, trusting, time.Second) {
			t.Errorf("%s: a door that asked for a certificate and refused the connector was called silent", name)
		}
		door.Close()
	}
	// A door that accepts the connection and closes it has answered too.
	closes, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closes.Close()
	go func() {
		for {
			c, err := closes.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if doorCompletesNoConnection(ctx, "https://"+closes.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12}, time.Second) {
		t.Error("a door that closed the connection was called silent; its machine is not gone")
	}
}
