package main

// enrolment_retry.go — a first enrolment that did not get through is tried again.
//
// ★ FOUND 2026-12-06 (C051W-E16, the operator's decision A; the macOS agent got the same change that day). A
// first enrolment that failed stood aside — no filters, no DNS takeover — and never asked again until the
// service was next started. A machine installed while the deployment was briefly out of reach stayed unsteered
// until somebody restarted it or rebooted, and the log said it had "no enrolment token" when it had one.
//
// Now: when the enrolment request did not get through (unreachable, timed out) or the server answered 5xx, it is
// asked again — five seconds after, doubling to every five minutes — while the machine stands aside exactly as
// before (names keep resolving). A refusal (4xx: a spent, wrong or withdrawn token) is not asked again: the same
// token gets the same answer, and a person has to issue a new one. Nothing after the request is retried either:
// once the server has issued an identity, the token is spent.

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/enroll"
)

const (
	enrolRetryFirstWait = 5 * time.Second
	enrolRetryMaxWait   = 5 * time.Minute
)

// enrolRequestError marks a failure of the enrolment REQUEST itself — before the server issued anything — so
// the retry decision is only ever made about that step.
type enrolRequestError struct{ err error }

func (e enrolRequestError) Error() string { return e.err.Error() }
func (e enrolRequestError) Unwrap() error { return e.err }

// enrolmentWorthRetrying says whether a failed first enrolment should be asked again, and why, in words for
// the log.
func enrolmentWorthRetrying(err error) (bool, string) {
	var req enrolRequestError
	if !errors.As(err, &req) {
		return false, "the failure came after the enrolment request (or before it could be made), so asking again would not change it"
	}
	var answer *enroll.AnswerError
	if errors.As(err, &answer) {
		if answer.Status >= 500 {
			return true, fmt.Sprintf("the enrolment server answered %d", answer.Status)
		}
		return false, "the enrolment was refused; the same token gets the same answer, so a new one has to be issued"
	}
	// Certificate problems are answers about trust, not about reachability: asking again cannot fix them.
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &invalid) ||
		strings.Contains(err.Error(), "remote error: tls: ") {
		return false, "the enrolment server's certificate was not accepted (or it refused this machine's handshake)"
	}
	var netErr net.Error
	var dnsErr *net.DNSError
	var opErr *net.OpError
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &dnsErr) || errors.As(err, &opErr) ||
		(errors.As(err, &netErr) && netErr.Timeout()) {
		return true, "the enrolment server could not be reached"
	}
	return false, "the failure was not one that asking again would change"
}

// nextEnrolRetryWait doubles the wait, from enrolRetryFirstWait up to enrolRetryMaxWait.
func nextEnrolRetryWait(prev time.Duration) time.Duration {
	if prev <= 0 {
		return enrolRetryFirstWait
	}
	next := prev * 2
	if next > enrolRetryMaxWait {
		next = enrolRetryMaxWait
	}
	return next
}

// retryFirstEnrolment asks again until it succeeds, a failure is not worth retrying, or stop closes. It returns
// true when the machine is now enrolled. after is time.After in production.
func retryFirstEnrolment(stop <-chan struct{}, attempt func() error, after func(time.Duration) <-chan time.Time) bool {
	wait := time.Duration(0)
	for {
		wait = nextEnrolRetryWait(wait)
		fmt.Printf("steer: enrolment will be asked again in %s (standing aside meanwhile: traffic is not steered, names resolve as usual)\n", wait)
		select {
		case <-stop:
			return false
		case <-after(wait):
		}
		err := attempt()
		if err == nil {
			return true
		}
		retry, why := enrolmentWorthRetrying(err)
		fmt.Printf("steer: self-enrolment failed again (%v) — %s\n", err, why)
		if !retry {
			fmt.Println("steer: not asking again; " + standAsideMessage(err, true))
			return false
		}
	}
}

// standAsideMessage says why this machine is not steering, from what actually happened. It used to say "has no
// enrolment token" in every case, including a machine whose token was present and whose enrolment had failed.
func standAsideMessage(enrolErr error, tokenPresent bool) string {
	if enrolErr == nil && !tokenPresent {
		return notEnrolledOperatorMessage
	}
	if enrolErr == nil {
		return "this device is not enrolled — traffic is NOT being steered or inspected."
	}
	return fmt.Sprintf("this device is not enrolled: the enrolment with the token it has did not succeed (%v) — "+
		"traffic is NOT being steered or inspected.", enrolErr)
}
