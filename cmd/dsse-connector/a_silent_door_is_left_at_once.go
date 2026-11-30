package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"time"
)

// a_silent_door_is_left_at_once.go — a door whose machine is gone is told apart from a door that answers slowly.
//
// ★★ THREE HEARTBEATS WERE THE ONLY EVIDENCE, AND THEY ARE SLOW EVIDENCE FOR A MACHINE THAT IS GONE (measured
// 2026-11-17, three regions). The connector leaves a door after three heartbeats in a row have failed: five
// seconds apart, five seconds each to time out. When the machine it was connected to lost power that was 16 to
// 18 seconds, and for all of them every private application behind the connector was unreachable from every
// region. The next door in its list had lost power too, and cost another 15.
//
// The three are there for a reason that still holds: the heartbeat is answered after the Edge has written to
// the deployment's database, the database is shared by every region, and a database that stalls makes every
// door's heartbeat late at once. A connector that left on the first late heartbeat would turn one stall into
// every connector changing region together.
//
// So the two cases are told apart by a question no database is behind. A heartbeat that fails as unreachable is
// followed by one attempt to complete a connection to the same door — TCP and the TLS handshake, nothing sent.
// A door that completes it is alive and is given its three heartbeats as before. A door that does not is left
// now, and a door that does not complete it either is not waited at on the way to the next.

// How long a door is given to complete a connection. It is the door's own machine answering, with no lookup
// behind it; a door across an ocean completes a handshake in well under a second.
const connectorDoorSilenceAfter = 2 * time.Second

// connectorDoorSilence returns the check for the transport this connector uses to its doors.
func connectorDoorSilence(tlsConfig *tls.Config) func(context.Context, string) bool {
	return func(ctx context.Context, door string) bool {
		return doorCompletesNoConnection(ctx, door, tlsConfig, connectorDoorSilenceAfter)
	}
}

// doorCompletesNoConnection reports whether the door failed to complete a connection within the time given.
// A door that cannot be judged — its address does not parse — is not called silent.
func doorCompletesNoConnection(ctx context.Context, door string, tlsConfig *tls.Config, within time.Duration) bool {
	u, err := url.Parse(door)
	if err != nil || u.Hostname() == "" {
		return false
	}
	port := u.Port()
	secure := u.Scheme == "https" || u.Scheme == "wss"
	if port == "" {
		port = "80"
		if secure {
			port = "443"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return true
	}
	defer conn.Close()
	if !secure {
		return false
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if tlsConfig != nil {
		cfg = tlsConfig.Clone()
	}
	if cfg.ServerName == "" {
		cfg.ServerName = u.Hostname()
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	err = tls.Client(conn, cfg).HandshakeContext(ctx)
	if err == nil {
		return false
	}
	// ★ ONLY SAYING NOTHING IS SILENCE. The connection was made, so a machine is there; what remains to be told
	// apart is a handshake that ran out of time from one that was answered. A door that refused this
	// connector's certificate, was not believed, closed the connection or reset it has answered — and a refusal
	// sent by the other side does not arrive as any one error type that could be listed here: over TLS 1.2 it
	// is a network error wrapping the alert. So the question asked is the one that has a single answer: did
	// the time run out.
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return true
	}
	return false
}

// skipSilentDoors moves past the doors after a failover that do not complete a connection either, so that a
// second lost region is not waited at. It stops at the first door that answers, or when every other door has
// been tried: with nothing answering, the connector stays on the walk it would have made anyway.
func skipSilentDoors(ctx context.Context, doors *connectorEndpoints, next string, silent func(context.Context, string) bool) string {
	if silent == nil || next == "" {
		return next
	}
	for tried := 0; tried < doors.count()-2; tried++ {
		selected := doors.selection()
		if selected.url == "" || !silent(ctx, selected.url) {
			return selected.url
		}
		if moved := doors.advanceIfSelected(selected, errors.New("does not complete a connection")); moved == "" {
			return selected.url
		}
	}
	return doors.selection().url
}
