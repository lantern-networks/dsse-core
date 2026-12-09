package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// records_go_to_their_regions_control_plane.go — the records an Edge makes most of go to its own region's
// control plane, whichever control plane leads.
//
// ★★★ WHY (2026-11-15). Every Edge shipped every record to the leader: all of a deployment's records crossed to
// one region and entered one process, and that process wrote them all into the log store. Once the log store
// became one replicated table on every machine that holds state, any of its replicas takes a write and the
// others copy it — so the leader no longer has to be the one that writes. The streams below are only STORED by
// the receiver; nothing about them changes the control plane's own state. They are what grows with traffic
// (access is one record per decision), so they go to the control plane in the Edge's own region, which writes
// them into its own replica.
//
// ★ THE OTHERS STILL GO TO THE LEADER. audit carries agent update outcomes into the agent telemetry store,
// device_state folds into the leader's fleet projection, device certificates and observed exclusions feed state
// the leader holds, and observation reports are applied under the leader's write lease. Sending those anywhere
// else would leave the leader's state short of them.
//
// ★ HOW THE REGION'S CONTROL PLANE IS REACHED: by its per-node name, <region>-control-plane-a.admin.<host>
// (every server certificate carries *.admin.<host>), dialled at its machine's door on 443, which routes that name
// to that node and no other. The installer writes the list (DSSE_CP_INGEST_TARGETS), this machine's own control
// plane first. When none of them answers, the records take the leader's path, as they always did.
var auditIngestRegionalTargetsFlag = flag.String("audit-ingest-regional-targets", "", "this region's control planes as https://<name>@<address>:<port>, comma-separated, preferred first: the records only stored (access, inspection events, connector, configuration generations) are shipped there whichever control plane leads, and take the -audit-ingest-url path when none answers (empty = everything takes that path)")

var regionalShipStreams = []string{"access.log.jsonl", "inspection_events.log.jsonl", "connector.log.jsonl",
	"config_generations.log.jsonl"}

// withoutStreams is all minus remove, in all's order.
func withoutStreams(all, remove []string) []string {
	drop := map[string]bool{}
	for _, s := range remove {
		drop[s] = true
	}
	out := []string{}
	for _, s := range all {
		if !drop[s] {
			out = append(out, s)
		}
	}
	return out
}

type regionalTarget struct {
	base string // https://<name>:<port>, what the request URL names
	host string // <name>:<port>, the URL's host
	dial string // <address>:<port>, where it is dialled
}

// parseRegionalTargets reads https://<name>@<address>:<port>, comma-separated, in order of preference.
func parseRegionalTargets(raw string) ([]regionalTarget, error) {
	var out []regionalTarget
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		rest, ok := strings.CutPrefix(entry, "https://")
		name, at, found := strings.Cut(rest, "@")
		if !ok || !found || strings.TrimSpace(name) == "" || strings.ContainsAny(name, "/:") {
			return nil, fmt.Errorf("regional ingest target %q is not https://<name>@<address>:<port>", entry)
		}
		_, port, err := net.SplitHostPort(at)
		if err != nil || port == "" {
			return nil, fmt.Errorf("regional ingest target %q has no address:port: %v", entry, err)
		}
		host := net.JoinHostPort(name, port)
		out = append(out, regionalTarget{base: "https://" + host, host: host, dial: at})
	}
	return out, nil
}

// regionalTargetBackoff is how long a target that failed is passed over before it is tried again.
const regionalTargetBackoff = 30 * time.Second

// regionalRouter dials each target at its address and remembers which ones are failing.
// restart-durability: ephemeral — which targets failed in the last 30 seconds; a restart forgets it and costs
// at most one request to a control plane that is still away, after which the records take the next target.
// populated-by: side_effect — the answers to this Edge's own shipments through RoundTrip; a target nothing is
// shipped to keeps no state, which is what "not known to be failing" should be.
type regionalRouter struct {
	targets []regionalTarget
	next    http.RoundTripper
	now     func() time.Time

	mu           sync.Mutex
	failingUntil map[string]time.Time
}

func newRegionalRouter(targets []regionalTarget, base *http.Transport) *regionalRouter {
	dials := map[string]string{}
	for _, t := range targets {
		dials[t.host] = t.dial
	}
	transport := base.Clone()
	inner := base.DialContext
	if inner == nil {
		inner = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if at, ok := dials[addr]; ok {
			addr = at
		}
		return inner(ctx, network, addr)
	}
	// ★ THE TLS DIAL TOO (2026-12-05, the lab's E3). The shipper's transport ends each connection with the
	// certificate it presented (endsWithItsCertificate), so an HTTPS request is dialled by its DialTLSContext, and
	// that function holds the DialContext it was built with. The clone above kept it, so no HTTPS request ever saw
	// the mapping: each target was looked up by its per-node name, which only its machine's door knows, failed in
	// DNS, was passed over for 30 seconds, and every record took the leader's path — while the shipper logged
	// "FAILING" every 30 seconds and "recovered" a second later. The TLS dial is built again here on the mapped
	// dial; the name stays the address the TLS dial sees, so the door is still asked for it by name (SNI).
	if base.DialTLSContext != nil {
		transport.DialTLSContext = nil
		transport = endsWithItsCertificate(transport)
	}
	return &regionalRouter{targets: targets, next: transport, now: time.Now, failingUntil: map[string]time.Time{}}
}

// current is the base URL to ship to now: the first target not passed over, or "" when all of them are.
func (r *regionalRouter) current() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for _, t := range r.targets {
		if until, failing := r.failingUntil[t.host]; !failing || !now.Before(until) {
			return t.base
		}
	}
	return ""
}

func (r *regionalRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	host := req.URL.Host
	r.mu.Lock()
	defer r.mu.Unlock()
	known := false
	for _, t := range r.targets {
		known = known || t.host == host
	}
	if !known {
		return resp, err
	}
	// A refusal is the receiver's answer about a record, not about whether it is there to answer.
	if err != nil || resp.StatusCode >= 500 {
		r.failingUntil[host] = r.now().Add(regionalTargetBackoff)
	} else {
		delete(r.failingUntil, host)
	}
	return resp, err
}

// newRegionalAuditShipper is the shipper of regionalShipStreams. With every target passed over, its records
// take the leader's path: fallbackURL, or the multi-region selector once it is wired in (setEndpoints).
func newRegionalAuditShipper(targets []regionalTarget, fallbackURL, token, caPEMFile, spoolPath, clientCertFile, clientKeyFile string) (*remoteAuditShipper, error) {
	return newRemoteAuditShipperWith(fallbackURL, token, caPEMFile, regionalShipStreams, 0, spoolPath, clientCertFile, clientKeyFile,
		func(s *remoteAuditShipper) {
			if base, ok := s.client.Transport.(*http.Transport); ok {
				router := newRegionalRouter(targets, base)
				s.client.Transport = router
				s.regional = router
			}
		})
}
