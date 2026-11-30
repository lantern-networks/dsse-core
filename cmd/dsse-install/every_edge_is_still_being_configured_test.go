package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An Edge's health surface that answers a different pull state on each reading; the last one repeats.
func edgeReportingPulls(t *testing.T, readings ...map[string]any) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	asked := &atomic.Int64{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(asked.Add(1)) - 1
		if n >= len(readings) {
			n = len(readings) - 1
		}
		pull := map[string]any{"enabled": true, "have_applied": true, "poll_interval": "10s"}
		for k, v := range readings[n] {
			pull[k] = v
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"role": "edge", "config_pull": pull})
	}))
	t.Cleanup(server.Close)
	return server, asked
}

func withoutSleeping(t *testing.T) *time.Duration {
	t.Helper()
	slept := new(time.Duration)
	previous := edgeConfigPullPause
	edgeConfigPullPause = func(d time.Duration) { *slept += d }
	t.Cleanup(func() { edgeConfigPullPause = previous })
	return slept
}

const bundleChanged = `control plane returned 503: {"error":"configuration changed while preparing the bundle; retry"}`

// Measured 2026-11-16: under three administrative writes a second an Edge was refused 6 pulls in 43 and applied
// the next each time, and -verify read one of the six as a broken deployment.
func TestAnEdgeRefusedOnePullIsJudgedOnItsNext(t *testing.T) {
	withoutSleeping(t)
	edge, asked := edgeReportingPulls(t,
		map[string]any{"last_poll_at": "2026-11-16T12:15:24Z", "last_error": bundleChanged, "last_error_at": "2026-11-16T12:15:24Z"},
		map[string]any{"last_poll_at": "2026-11-16T12:15:24Z", "last_error": bundleChanged, "last_error_at": "2026-11-16T12:15:24Z"},
		map[string]any{"last_poll_at": "2026-11-16T12:15:34Z"},
	)
	results := verifyEveryEdgeIsStillBeingConfigured(edge.Client(), []string{edge.URL})
	if len(results) != 1 || !results[0].ok {
		t.Fatalf("an Edge that applied the pull after a refused one was reported as not configured: %+v", results)
	}
	if !strings.Contains(results[0].note, "configuration changed while preparing the bundle") || !strings.Contains(results[0].note, edge.URL) {
		t.Errorf("the refused pull is not named in the result, so the reader cannot tell it happened: %s", results[0].note)
	}
	if asked.Load() != 3 {
		t.Errorf("the Edge was read %d times, want 3: until its last pull is a later one", asked.Load())
	}
}

func TestAnEdgeRefusedTwoPullsInARowIsNotBeingConfigured(t *testing.T) {
	withoutSleeping(t)
	for _, c := range []struct {
		name, refusal string
		credential    bool
	}{
		{"its credential is refused", "control plane returned 401: unauthorized", true},
		{"the bundle keeps changing", bundleChanged, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			edge, _ := edgeReportingPulls(t,
				map[string]any{"last_poll_at": "2026-11-16T12:15:24Z", "last_error": c.refusal, "last_error_at": "2026-11-16T12:15:24Z"},
				map[string]any{"last_poll_at": "2026-11-16T12:15:34Z", "last_error": c.refusal, "last_error_at": "2026-11-16T12:15:34Z"},
			)
			results := verifyEveryEdgeIsStillBeingConfigured(edge.Client(), []string{edge.URL})
			if len(results) != 1 || results[0].ok {
				t.Fatalf("an Edge refused two pulls in a row passed: %+v", results)
			}
			note := results[0].note
			if !strings.Contains(note, "12:15:24Z") || !strings.Contains(note, "12:15:34Z") {
				t.Errorf("the result does not show both refused pulls: %s", note)
			}
			// The advice is about FLEET_SECRET, which -bootstrap-admin does not change: restarting every Edge after the
			// bootstrap is no remedy (sixteenth review of 2026-11-20).
			if got := strings.Contains(note, "-new-fleet-secret"); got != c.credential {
				t.Errorf("advice about the fleet credential present = %v, want %v: %s", got, c.credential, note)
			}
			if strings.Contains(note, "-bootstrap-admin") {
				t.Errorf("the advice sends the operator to restart the Edges after -bootstrap-admin: %s", note)
			}
		})
	}
}

// An Edge that stopped pulling is not excused by the wait: it is given two of its own intervals and no more.
func TestAnEdgeThatDoesNotPullAgainIsNotBeingConfigured(t *testing.T) {
	slept := withoutSleeping(t)
	edge, _ := edgeReportingPulls(t,
		map[string]any{"poll_interval": "4s", "last_poll_at": "2026-11-16T12:15:24Z", "last_error": bundleChanged, "last_error_at": "2026-11-16T12:15:24Z"},
	)
	results := verifyEveryEdgeIsStillBeingConfigured(edge.Client(), []string{edge.URL})
	if len(results) != 1 || results[0].ok || !strings.Contains(results[0].note, "has not pulled again") {
		t.Fatalf("an Edge whose last pull failed and that never pulled again was not reported as such: %+v", results)
	}
	if *slept < 8*time.Second || *slept > 10*time.Second {
		t.Errorf("waited %s for an Edge that pulls every 4s, want two of its intervals", *slept)
	}
}

func TestAnEdgeWhoseLastPullSucceededIsNotReadTwice(t *testing.T) {
	slept := withoutSleeping(t)
	edge, asked := edgeReportingPulls(t, map[string]any{"last_poll_at": "2026-11-16T12:15:24Z"})
	results := verifyEveryEdgeIsStillBeingConfigured(edge.Client(), []string{edge.URL})
	if len(results) != 1 || !results[0].ok || asked.Load() != 1 || *slept != 0 {
		t.Fatalf("a healthy Edge was read %d times over %s: %+v", asked.Load(), *slept, results)
	}
}

// Found in review. An Edge reports the time of a pull to the second. One that pulls ten times a second was
// refused and applied the next pull inside the same reported second, and the check — which knew it had pulled
// again only by that time — reported a recovered Edge as refused.
func TestAnEdgeThatRecoversInsideOneReportedSecondIsNotCalledRefused(t *testing.T) {
	withoutSleeping(t)
	edge, _ := edgeReportingPulls(t,
		map[string]any{"poll_interval": "100ms", "last_poll_at": "2026-11-16T12:15:24Z", "last_error": bundleChanged, "last_error_at": "2026-11-16T12:15:24Z"},
		map[string]any{"poll_interval": "100ms", "last_poll_at": "2026-11-16T12:15:24Z"},
	)
	results := verifyEveryEdgeIsStillBeingConfigured(edge.Client(), []string{edge.URL})
	if len(results) != 1 || !results[0].ok {
		t.Fatalf("an Edge whose failure is gone was reported as not configured: %+v", results)
	}
}
