package main

// expired_refusal_renewal.go — a door that says "expired certificate" brings the renewal check forward.
//
// ★ MEASURED 2026-12-06 (sa.lab051, the device's certificate fifteen days past its expiry). The door refused this
// device 81 times with `remote error: tls: expired certificate`, and the agent never went to the recovery door:
// the renewal check runs on the process's own schedule (30 s after start, then up to every six hours), so a device
// whose certificate expired while the service kept running — asleep across the expiry, say — waited up to six
// hours, fail-closed, before it noticed what the door had already told it.
//
// Now a refusal that names the certificate as expired wakes the renewal check at once. The check decides as
// before: if this device's certificate has expired it recovers through the recovery door; if not, it logs why
// and goes back to its schedule. Repeated refusals wake it at most once a minute; the handshake backoff
// (door_refusal_backoff.go) is unchanged.

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const expiredRefusalMinGap = time.Minute

type expiredRefusalTrigger struct {
	mu     sync.Mutex
	now    func() time.Time
	minGap time.Duration
	last   time.Time
	wake   chan struct{}
}

func newExpiredRefusalTrigger() *expiredRefusalTrigger {
	return &expiredRefusalTrigger{now: time.Now, minGap: expiredRefusalMinGap, wake: make(chan struct{}, 1)}
}

// expiredRefusals is the process's one trigger: every caller that records a door refusal reports to it, and
// the renewal scheduler listens on its wake channel.
var expiredRefusals = newExpiredRefusalTrigger()

// isExpiredCertificateRefusal says whether err is the door's TLS alert certificate_expired, which Go reports as
// "remote error: tls: expired certificate".
func isExpiredCertificateRefusal(err error) bool {
	return err != nil && strings.Contains(err.Error(), "remote error: tls: expired certificate")
}

// note wakes the renewal check if err says this device's certificate has expired and the last wake was at
// least minGap ago. It reports whether it woke the check. Nil-safe; never blocks.
func (t *expiredRefusalTrigger) note(err error) bool {
	if t == nil || !isExpiredCertificateRefusal(err) {
		return false
	}
	t.mu.Lock()
	now := t.now()
	if !t.last.IsZero() && now.Sub(t.last) < t.minGap {
		t.mu.Unlock()
		return false
	}
	t.last = now
	t.mu.Unlock()
	fmt.Printf("certificate_renewal woken: the door says this device's certificate has expired (%v) — checking now, not at the next scheduled check\n", err)
	select {
	case t.wake <- struct{}{}:
	default: // a wake is already waiting; one check answers both
	}
	return true
}

// mergeWakes forwards every notification channel into one, coalescing bursts. Closed inputs are dropped.
func mergeWakes(chans ...<-chan struct{}) <-chan struct{} {
	var live []<-chan struct{}
	for _, c := range chans {
		if c != nil {
			live = append(live, c)
		}
	}
	switch len(live) {
	case 0:
		return nil
	case 1:
		return live[0]
	}
	out := make(chan struct{}, 1)
	for _, c := range live {
		go func(c <-chan struct{}) {
			for range c {
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}(c)
	}
	return out
}
