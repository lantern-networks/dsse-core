package main

import (
	"context"
	"log"
	"net/http"
	"time"
)

// Heartbeat liveness is separate from management request budgets and healthy
// long-lived data streams. Preserve an operator/client's shorter deadline.
func connectorHeartbeatHTTPClient(base *http.Client, timeout time.Duration) *http.Client {
	if base == nil {
		base = http.DefaultClient
	}
	client := *base
	if client.Timeout <= 0 || client.Timeout > timeout {
		client.Timeout = timeout
	}
	return &client
}

// runConnectorHeartbeats sends the heartbeat and decides, from its failures, when this connector leaves a door.
//
// silent, when given, answers one question about a door without asking it anything the deployment has to look
// up: does it complete a connection at all. See a_silent_door_is_left_at_once.go for what it changes.
func runConnectorHeartbeats(ctx context.Context, doors *connectorEndpoints, send func(string) error, register func(), interval time.Duration, silent ...func(context.Context, string) bool) {
	var doorIsSilent func(context.Context, string) bool
	if len(silent) > 0 {
		doorIsSilent = silent[0]
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var tested connectorDoorSelection
	consecutive := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		selected := doors.selection()
		if selected.url == "" {
			consecutive = 0
			continue // no data or heartbeat through the profile-only address
		}
		err := send(selected.url)
		if ctx.Err() != nil {
			return
		}
		if doors.selection() != selected {
			consecutive = 0
			continue
		}
		if err == nil {
			consecutive = 0
			continue
		}
		if tested != selected {
			consecutive = 0
			tested = selected
		}
		consecutive++
		log.Printf("send connector heartbeat (%d in a row): %v", consecutive, err)
		if consecutive < 3 {
			// Three in a row, unless the door does not complete a connection either: then this is not a slow
			// answer, and two more heartbeats would only be time the estate behind this connector is cut off.
			if doorIsSilent == nil || !doorIsUnreachable(err) || !doorIsSilent(ctx, selected.url) {
				continue
			}
			log.Printf("connector heartbeat: %s does not complete a connection either; leaving it without waiting for more heartbeats", selected.url)
		}
		if doorIsUnreachable(err) {
			next := doors.advanceIfSelected(selected, err)
			next = skipSilentDoors(ctx, doors, next, doorIsSilent)
			if next == "" || doors.selection() != selected {
				// A failed heartbeat describes the old door, not the new one.
				// Existing fleet identity and the tunnel workers already let the
				// connector join another Edge. Check that door's heartbeat before
				// deciding it needs registration. A redundant registration can wait
				// for CP reporting and falsely move a healthy replacement Region.
				// A real unknown/refused identity still reaches register below on
				// that door's own consecutive HTTP failures.
				consecutive = 0
				continue
			}
		}
		register()
		consecutive = 0
	}
}
