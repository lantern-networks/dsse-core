package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enroll"
)

func TestOnlyAnEnrolmentThatDidNotGetThroughIsAskedAgain(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connectex: No connection could be made")}
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"unreachable", enrolRequestError{err: dial}, true},
		{"timed out", enrolRequestError{err: context.DeadlineExceeded}, true},
		{"name not found", enrolRequestError{err: &net.DNSError{Err: "no such host", Name: "agents.example"}}, true},
		{"server error", enrolRequestError{err: &enroll.AnswerError{Status: 503}}, true},
		{"server error with words", enrolRequestError{err: &enroll.AnswerError{Status: 500, Refusal: "store unavailable"}}, true},
		{"refused token", enrolRequestError{err: &enroll.AnswerError{Status: 403, Refusal: "invalid or missing eligibility token"}}, false},
		{"handshake refused", enrolRequestError{err: errors.New("remote error: tls: bad certificate")}, false},
		// After the request: the identity was issued and the token is spent.
		{"probe after issue", errors.New("the issued identity could not complete a (T) request"), false},
		{"unreachable but not the request", dial, false},
	} {
		if got, why := enrolmentWorthRetrying(c.err); got != c.want || why == "" {
			t.Errorf("%s: retry=%v (%q), want %v", c.name, got, why, c.want)
		}
	}
}

func TestEnrolmentRetryWaitsDoubleFromFiveSecondsToFiveMinutes(t *testing.T) {
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 5 * time.Minute, 5 * time.Minute}
	w := time.Duration(0)
	for i, x := range want {
		w = nextEnrolRetryWait(w)
		if w != x {
			t.Fatalf("wait %d = %s, want %s", i+1, w, x)
		}
	}
}

func instant(time.Duration) <-chan time.Time {
	c := make(chan time.Time, 1)
	c <- time.Now()
	return c
}

func TestAFirstEnrolmentIsAskedAgainUntilItGetsThrough(t *testing.T) {
	calls := 0
	ok := retryFirstEnrolment(make(chan struct{}), func() error {
		calls++
		if calls < 3 {
			return enrolRequestError{err: context.DeadlineExceeded}
		}
		return nil
	}, instant)
	if !ok || calls != 3 {
		t.Fatalf("enrolled=%v after %d attempts, want enrolled after 3", ok, calls)
	}
}

func TestARefusedEnrolmentIsNotAskedAgain(t *testing.T) {
	calls := 0
	ok := retryFirstEnrolment(make(chan struct{}), func() error {
		calls++
		return enrolRequestError{err: &enroll.AnswerError{Status: 403, Refusal: "token already used"}}
	}, instant)
	if ok || calls != 1 {
		t.Fatalf("enrolled=%v after %d attempts, want one attempt and no enrolment", ok, calls)
	}
}

func TestStoppingTheServiceEndsTheRetries(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	never := func(time.Duration) <-chan time.Time { return nil }
	if retryFirstEnrolment(stop, func() error { t.Fatal("asked after stop"); return nil }, never) {
		t.Fatal("a stopped retry reported enrolment")
	}
}

// The stand-aside line used to say "has no enrolment token" even when a token was there and its enrolment failed.
func TestTheStandAsideLineSaysWhatHappened(t *testing.T) {
	if got := standAsideMessage(nil, false); got != notEnrolledOperatorMessage {
		t.Fatalf("no token: %q", got)
	}
	got := standAsideMessage(enrolRequestError{err: context.DeadlineExceeded}, true)
	if strings.Contains(got, "no enrolment token") || !strings.Contains(got, "did not succeed") || !strings.Contains(got, "deadline exceeded") {
		t.Fatalf("failed enrolment: %q", got)
	}
}
