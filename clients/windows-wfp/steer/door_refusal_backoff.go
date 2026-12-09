package main

// door_refusal_backoff.go — space out new handshakes while the door refuses this device.
//
// ★ MEASURED 2026-12-06 (sa.lab051, after the deployment was restored to a backup that did not know this
// device's certificate). The door answered every handshake with `tls: bad certificate`, and the agent opened a
// new one for every DNS query and every flow: 3,756 refused handshakes in ten minutes, 3,707 of them from the
// DNS proxy. Nothing about the answer changes from one handshake to the next, so the dialling was load on the
// door and nothing else.
//
// A refusal — a TLS alert from the door, or a 401/403 answer — now holds new handshakes back: one second after
// the first, doubling to at most a minute, cleared by the first one that is admitted. Unreachable (timeouts,
// connection refused) is not a refusal and is not held back: failover and recovery depend on trying again soon.
// Fail-closed is unchanged — while held back, a query or flow fails at once, exactly as it would after a refused
// handshake; fail-open callers take their direct path, as they do for a refusal today.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	doorRefusalFirstWait = time.Second
	doorRefusalMaxWait   = time.Minute
)

type doorRefusalBackoff struct {
	mu    sync.Mutex
	now   func() time.Time
	wait  time.Duration
	until time.Time
	cause error  // the refusal that started the current wait
	what  string // for the log line: which caller is held back
}

// lastCause is the refusal the current wait answers. Nil-safe.
func (b *doorRefusalBackoff) lastCause() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cause
}

func newDoorRefusalBackoff(what string) *doorRefusalBackoff {
	return &doorRefusalBackoff{now: time.Now, what: what}
}

// held reports whether a new handshake should wait, and for how long. Nil-safe.
func (b *doorRefusalBackoff) held() (time.Duration, bool) {
	if b == nil {
		return 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	left := b.until.Sub(b.now())
	return left, left > 0
}

// refused records a refusal and returns how long new handshakes are now held back.
func (b *doorRefusalBackoff) refused(cause error) time.Duration {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.wait <= 0:
		b.wait = doorRefusalFirstWait
	case b.wait < doorRefusalMaxWait:
		b.wait *= 2
		if b.wait > doorRefusalMaxWait {
			b.wait = doorRefusalMaxWait
		}
	}
	b.until = b.now().Add(b.wait)
	b.cause = cause
	fmt.Printf("door_refusal_backoff %s: the door refused this device (%v) — next handshake in %s\n", b.what, cause, b.wait)
	// An "expired certificate" refusal also brings the renewal check forward (expired_refusal_renewal.go).
	expiredRefusals.note(cause)
	return b.wait
}

// admitted clears the backoff after a handshake the door accepted.
func (b *doorRefusalBackoff) admitted() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wait > 0 {
		fmt.Printf("door_refusal_backoff %s: admitted again — handshakes no longer held back\n", b.what)
	}
	b.wait = 0
	b.until = time.Time{}
	b.cause = nil
}

// errDoorRefusalHeld is returned instead of dialling while the backoff holds.
type errDoorRefusalHeld struct{ left time.Duration }

func (e errDoorRefusalHeld) Error() string {
	return fmt.Sprintf("the door refused this device; not asking again for %s", e.left.Round(100*time.Millisecond))
}

// isDoorRefusal says whether err is the door turning this device away, as opposed to the door being
// unreachable. A TLS alert sent by the peer arrives as "remote error: tls: …"; an answer of 401/403 from the
// DNS endpoint arrives as edgeDNSStatusError.
func isDoorRefusal(err error) bool {
	if err == nil {
		return false
	}
	var st *edgeDNSStatusError
	if errors.As(err, &st) {
		return st.status == 401 || st.status == 403
	}
	return strings.Contains(err.Error(), "remote error: tls: ")
}
