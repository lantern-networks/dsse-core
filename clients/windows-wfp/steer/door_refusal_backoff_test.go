package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDoorRefusalBackoffDoublesToAMinuteAndClearsOnAdmission(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	b := newDoorRefusalBackoff("test")
	b.now = func() time.Time { return now }
	if _, held := b.held(); held {
		t.Fatal("held before any refusal")
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute}
	for i, w := range want {
		if got := b.refused(errors.New("remote error: tls: bad certificate")); got != w {
			t.Fatalf("refusal %d: wait %s, want %s", i+1, got, w)
		}
	}
	if left, held := b.held(); !held || left != time.Minute {
		t.Fatalf("held=%v left=%s, want held for a minute", held, left)
	}
	now = now.Add(time.Minute)
	if _, held := b.held(); held {
		t.Fatal("still held after the wait")
	}
	b.admitted()
	if got := b.refused(errors.New("remote error: tls: bad certificate")); got != time.Second {
		t.Fatalf("after admission the wait starts again at %s, want 1s", got)
	}
	var nilB *doorRefusalBackoff
	if _, held := nilB.held(); held {
		t.Fatal("a nil backoff must never hold")
	}
}

func TestOnlyARefusalIsHeldBackNotAnOutage(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{errors.New(`Post "https://agents.region-b/steer/dns-query": remote error: tls: bad certificate`), true},
		{errors.New("remote error: tls: expired certificate"), true},
		{&edgeDNSStatusError{status: 403}, true},
		{&edgeDNSStatusError{status: 401}, true},
		{&edgeDNSStatusError{status: 502}, false}, // the Edge's own upstream failed
		{errors.New("dial tcp 13.114.182.149:443: i/o timeout"), false},
		{errors.New("connectex: No connection could be made because the target machine actively refused it."), false},
		{nil, false},
	} {
		if got := isDoorRefusal(c.err); got != c.want {
			t.Errorf("isDoorRefusal(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

// 2026-12-06: a refused device asked the door again for every DNS lookup. After one refusal the next lookups
// must not reach the door until the wait is over — and they must still fail (fail-closed is unchanged).
func TestARefusedDNSProxyStopsAskingTheDoorForAWhile(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	p := newDNSProxy(transportConfig{}, srv.URL, false, newEdgeHealth(3, time.Minute))
	p.cache = nil
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	for i := 0; i < 20; i++ {
		if _, err := p.resolve(q); err == nil {
			t.Fatal("a refused lookup must fail")
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("the door was asked %d times during the wait, want 1", n)
	}
}
