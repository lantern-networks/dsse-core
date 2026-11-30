package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// every_edge_is_still_being_configured.go
//
// ★★★ 68/68 ON A DEPLOYMENT WHOSE EVERY EDGE WAS 401 ON EVERY PULL (2026-09-03, measured on a lab stood up
// from nothing an hour earlier).
//
// The fleet credential is minted by -bootstrap-admin and written into deployment.env, and an Edge reads it
// only when it starts. An Edge started BEFORE that bootstrap holds none, and is refused everything
// afterwards: the config bundle, the revocation feed, and the enrolment-token lookup a device needs. It goes
// on serving what it booted with, and every screen says it is healthy.
//
// Nothing caught it, and the reasons are worth keeping:
//
//   - The Edge DOES track this and reports it to the control plane — over the same channel. When the
//     credential is missing that report is 401 too, so the fleet view shows nothing. A node cannot report
//     that it cannot report, and every check reading the fleet view passed.
//   - The one check that asked an Edge directly asked whether it had EVER applied a configuration. That is
//     true forever after the first successful pull at boot, including for a node refused every pull since.
//
// So this asks each Edge, on its own health surface, whether its LAST pull succeeded — a question whose
// answer changes when the thing breaks, reached over a path that does not depend on the thing that is broken.
type edgeConfigPull struct {
	URL         string
	Reachable   bool
	Enabled     bool
	HaveApplied bool
	Generation  uint64
	LastError   string
	LastErrorAt string
	LastPollAt  string
	// How often this Edge pulls, as it reports it. Zero when it does not say.
	PollInterval time.Duration
}

// edgeConfigPullState asks one Edge's health surface what its configuration pull is doing.
func edgeConfigPullState(client *http.Client, adminURL string) edgeConfigPull {
	state := edgeConfigPull{URL: strings.TrimRight(adminURL, "/")}
	code, body, err := getNodeHealth(client, state.URL+"/healthz")
	if err != nil || code != 200 {
		return state
	}
	state.Reachable = true
	var health struct {
		Role       string `json:"role"`
		ConfigPull struct {
			Enabled     bool   `json:"enabled"`
			HaveApplied bool   `json:"have_applied"`
			Generation  uint64 `json:"last_applied_generation"`
			LastError   string `json:"last_error"`
			LastErrorAt string `json:"last_error_at"`
			LastPollAt  string `json:"last_poll_at"`
			Interval    string `json:"poll_interval"`
		} `json:"config_pull"`
	}
	if json.Unmarshal(body, &health) != nil || health.Role != "edge" {
		state.Reachable = health.Role == "edge"
		return state
	}
	state.Enabled = health.ConfigPull.Enabled
	state.HaveApplied = health.ConfigPull.HaveApplied
	state.Generation = health.ConfigPull.Generation
	state.LastError = strings.TrimSpace(health.ConfigPull.LastError)
	state.LastErrorAt = health.ConfigPull.LastErrorAt
	state.LastPollAt = health.ConfigPull.LastPollAt
	state.PollInterval, _ = time.ParseDuration(strings.TrimSpace(health.ConfigPull.Interval))
	return state
}

// How the check waits between two readings of one Edge. A variable so that a test does not sleep.
var edgeConfigPullPause = time.Sleep

// edgeConfigPullAfterItsNextPull reads an Edge whose last pull failed again once it has pulled again, and
// returns that reading. settled is false when the Edge did not pull again within two of its own intervals.
//
// ★★ ONE REFUSED PULL IS NOT "NO LONGER CONFIGURED" (measured 2026-11-16). The control plane refuses a bundle
// whose configuration changed while it was being assembled and tells the Edge to retry; with three
// administrative writes a second, an Edge was refused 6 pulls in 43 and applied the pull after each one. This
// check read one of the six and called a healthy deployment broken, with advice about a credential that was
// not involved. What it exists to find — an Edge refused EVERY pull — is refused on the next pull as well, so
// that is the reading it judges.
func edgeConfigPullAfterItsNextPull(client *http.Client, first edgeConfigPull) (next edgeConfigPull, settled bool) {
	interval := first.PollInterval
	if interval <= 0 {
		interval = 10 * time.Second // what an Edge is started with; one that says otherwise is believed
	}
	pause := interval / 4
	for waited := time.Duration(0); waited <= 2*interval; waited += pause {
		edgeConfigPullPause(pause)
		next = edgeConfigPullState(client, first.URL)
		// ★ IT HAS PULLED AGAIN WHEN ANYTHING ABOUT ITS LAST PULL IS DIFFERENT. An Edge reports the time of a
		// pull to the second, so one that pulls more often than that can fail and succeed inside one reported
		// time: the time alone would say it had not pulled again, and a recovered Edge would be reported as
		// refused. The failure being gone, or being a later failure, says the same thing.
		if next.Reachable && ((next.LastPollAt != "" && next.LastPollAt != first.LastPollAt) ||
			next.LastError == "" || next.LastErrorAt != first.LastErrorAt) {
			return next, true
		}
	}
	return next, false
}

// verifyEveryEdgeIsStillBeingConfigured is the check itself.
func verifyEveryEdgeIsStillBeingConfigured(client *http.Client, edgeAdmins []string) []verifyResult {
	const name = "every Edge's last configuration pull succeeded"
	asked, failing, silent, retried := 0, []string{}, []string{}, []string{}
	credentialRefused := false
	for _, url := range edgeAdmins {
		state := edgeConfigPullState(client, url)
		if !state.Reachable {
			continue // a node that cannot be reached is another check's finding, not this one's
		}
		asked++
		switch {
		case !state.Enabled:
			// An authoritative-local node pulls from nobody, and that is not a fault.
			continue
		case state.LastError != "":
			next, settled := edgeConfigPullAfterItsNextPull(client, state)
			switch {
			case settled && next.LastError == "":
				retried = append(retried, fmt.Sprintf("%s (%s, at %s)", state.URL, state.LastError, state.LastErrorAt))
			case settled:
				failing = append(failing, fmt.Sprintf("%s (%s, at %s; and again: %s, at %s)",
					state.URL, state.LastError, state.LastErrorAt, next.LastError, next.LastErrorAt))
				credentialRefused = credentialRefused || strings.Contains(next.LastError, "401")
			default:
				failing = append(failing, fmt.Sprintf("%s (%s, at %s; and it has not pulled again since)",
					state.URL, state.LastError, state.LastErrorAt))
				credentialRefused = credentialRefused || strings.Contains(state.LastError, "401")
			}
		case state.LastPollAt == "":
			// ★ NEVER POLLED IS NOT THE SAME AS POLLED AND FINE. A node that has applied something at boot
			// and never polled since would otherwise read as healthy.
			silent = append(silent, state.URL)
		}
	}
	if asked == 0 {
		return []verifyResult{{name: name, ok: false, note: "no Edge could be asked, so this says nothing"}}
	}
	sort.Strings(failing)
	sort.Strings(silent)
	sort.Strings(retried)
	if len(failing) > 0 {
		advice := ""
		if credentialRefused {
			// The fleet's credential is FLEET_SECRET from the start, and -bootstrap-admin does not change it
			// (sixteenth review of 2026-11-20: this told the operator to restart every Edge after it).
			advice = ". The control plane refused their credential: an Edge started before FLEET_SECRET was " +
				"given or replaced (dsse-install -new-fleet-secret) still presents the earlier one — restart those " +
				"Edges once the control planes run with the new value; and a deployment without FLEET_SECRET in " +
				"deployment.env has none to present"
		}
		return []verifyResult{{name: name, ok: false, note: fmt.Sprintf(
			"%d of %d Edge(s) failed two pulls in a row and are serving the last configuration they applied, "+
				"which every other screen reports as healthy: %s%s",
			len(failing), asked, strings.Join(failing, "; "), advice)}}
	}
	if len(silent) > 0 {
		return []verifyResult{{name: name, ok: false, note: fmt.Sprintf(
			"%d of %d Edge(s) have never polled the control plane: %s", len(silent), asked, strings.Join(silent, ", "))}}
	}
	if len(retried) > 0 {
		return []verifyResult{{name: name, ok: true, note: fmt.Sprintf(
			"all %d Edge(s) applied their most recent pull; %d had failed the one before it and were read "+
				"again after their next: %s", asked, len(retried), strings.Join(retried, "; "))}}
	}
	return []verifyResult{{name: name, ok: true, note: fmt.Sprintf(
		"all %d Edge(s) applied their most recent pull — asked of each node's own health surface, because an "+
			"Edge that cannot reach the authority cannot report that it cannot", asked)}}
}
