package edgeplane

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tunnel"
)

// a_connector_is_looked_for_in_the_other_regions.go — before a flow to something a connector fronts is refused,
// the Edges of the other regions are asked to carry it.
//
// ★★★ WHERE A CONNECTOR IS WAS KNOWN ONLY THROUGH THE LEADER (measured 2026-11-17 and 2026-11-18, three
// regions). A connector that loses its door moves to another region within seconds. The Edge it arrives at
// reports that to the control plane that leads, and the Edges of the other regions learn it with their next
// poll. While nothing leads there is nobody to report to and nothing to poll: the machine holding the leader
// lost power, and for fifteen minutes one region's devices could reach no private application, with the
// connector attached and healthy one region away. With a leader chosen in seconds it was still a minute.
//
// The catalogue is the slow copy, and the Edge that holds the tunnel is the fact. So when every way this node
// knows has failed, it asks: the flow is offered, over the links this node already holds, to the Edges of each
// other region the organization may use. An Edge that holds a tunnel for a connector fronting the destination
// carries it; one that does not refuses, because the receiving side of a link never relays onward. Which region
// carried it is remembered for a short while and tried first, so the flows that follow do not walk the same
// dead ends.
//
// ★ NOTHING HERE WIDENS A BOUNDARY. Only regions inside the organization's residency are asked, by this node;
// the receiving Edge applies the same boundary to itself before it uses a tunnel it holds.

// PeerRegionLister is what a PeerEdgeProvider adds when it can say which regions it holds links to.
type PeerRegionLister interface {
	PeerRegions() []string
}

// How long one other region is given to carry a flow it is offered. A region whose machine is gone answers
// nothing; a region that does not hold the connector refuses at once.
var askAnotherRegionWithin = 5 * time.Second

// How long the region that carried a destination is tried first. Long enough to cover the time the deployment
// takes to tell this node where the connector is; after it, the catalogue is asked first again.
const anotherRegionRememberedFor = 2 * time.Minute

type carriedElsewhere struct {
	region string
	at     time.Time
}

var regionsThatCarried sync.Map // organization + "\x00" + destination -> carriedElsewhere

func carriedKey(tenantID, destination string) string {
	return strings.TrimSpace(tenantID) + "\x00" + strings.ToLower(strings.TrimSpace(destination))
}

// regionThatCarried returns the region that last carried this destination from here, while that is remembered.
func regionThatCarried(tenantID, destination string, now time.Time) string {
	clearRegionsPastTheirTime(now)
	v, ok := regionsThatCarried.Load(carriedKey(tenantID, destination))
	if !ok {
		return ""
	}
	c := v.(carriedElsewhere)
	if now.Sub(c.at) > anotherRegionRememberedFor {
		regionsThatCarried.Delete(carriedKey(tenantID, destination))
		return ""
	}
	return c.region
}

// rememberRegionThatCarried notes the region, and every so often clears away what is past its time: an entry is
// otherwise looked at only when its own destination is asked for again, and a destination reached once during
// an outage would be kept for as long as the process runs.
func rememberRegionThatCarried(tenantID, destination, region string, now time.Time) {
	regionsThatCarried.Store(carriedKey(tenantID, destination), carriedElsewhere{region: region, at: now})
	clearRegionsPastTheirTime(now)
}

// clearRegionsPastTheirTime runs at most once in the time a region is remembered for. It is called from the
// look every flow to something a connector fronts makes, so what the last outage left behind is cleared away
// by ordinary traffic, not only by the next outage (second review of 2026-11-18).
func clearRegionsPastTheirTime(now time.Time) {
	if last := regionsLastSwept.Load(); now.UnixNano()-last > int64(anotherRegionRememberedFor) && regionsLastSwept.CompareAndSwap(last, now.UnixNano()) {
		regionsThatCarried.Range(func(k, v any) bool {
			if now.Sub(v.(carriedElsewhere).at) > anotherRegionRememberedFor {
				regionsThatCarried.Delete(k)
			}
			return true
		})
	}
}

var regionsLastSwept atomic.Int64

// forgetRegionThatCarried drops the memory: the ordinary way worked again, or the remembered region did not.
func forgetRegionThatCarried(tenantID, destination string) {
	regionsThatCarried.Delete(carriedKey(tenantID, destination))
}

// openOverSession is how a flow is opened over a tunnel session, and openOverSessionSaying the same with the
// far end's word on whether it opened the flow through a connector's tunnel. Variables so that a test can
// stand in for them.
var (
	openOverSession       = openConnectorTunnelTCPConn
	openOverSessionSaying = openConnectorTunnelTCPConnSaying
)

// errNotThroughAConnector is an Edge that opened a connection and did not say a connector carried it.
var errNotThroughAConnector = errors.New("the Edge asked opened a connection without saying a connector carried it")

// openOverALink opens a flow over a link to another Edge, and keeps it only when that Edge says a connector's
// tunnel carried it. One that opened a connection and did not say so has its connection closed, and
// errNotThroughAConnector is returned.
//
// ★★★ THE ORDINARY WAY ASKS THE SAME QUESTION, AND TAKES NO OTHER ANSWER (reviews of 2026-11-18; decided by
// the operator the same day). That a destination is reached through a connector is part of what was asked
// for: which machine the connection leaves from, and which network it arrives in. An Edge of a release before
// the question existed answers an open the same way whether it used a connector's tunnel or dialled the
// destination itself, so its answer cannot be told apart from a flow that went around the connector.
//
// So a flow over a link to another Edge is kept only when that Edge says a connector carried it, on every
// path — the region the record names as much as a region found by asking. A draft kept one exception, for the
// recorded region while machines are replaced one at a time; it was wider than it was described (it also
// applied when an Edge that could have said so merely did not answer in time), and it was removed. While
// machines are being replaced, a flow whose only way is through an Edge of the earlier release is refused,
// and the order of replacement is what keeps that short: see docs/operations.md.
func openOverALink(ctx context.Context, session *tunnel.Session, destination string, port int, tenantID string) (net.Conn, error) {
	return openOverALinkWith(openOverSessionSaying, ctx, session, destination, port, tenantID)
}

func openOverALinkWith(open func(context.Context, *tunnel.Session, string, int, string) (net.Conn, bool, error),
	ctx context.Context, session *tunnel.Session, destination string, port int, tenantID string) (net.Conn, error) {
	c, said, err := open(ctx, session, destination, port, tenantID)
	if err == nil && c != nil && !said {
		_ = c.Close()
		return nil, errNotThroughAConnector
	}
	return c, err
}

// openWithin opens the flow over the session and gives up waiting after the limit. The open is made under the
// caller's own context, which the carried connection goes on using; an open that completes after the wait was
// given up is closed.
func openWithin(ctx context.Context, session *tunnel.Session, destination string, port int, tenantID string, limit time.Duration) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result, 1)
	open := openOverSessionSaying // read here, by the caller, not by the goroutine that may outlive the wait
	go func() {
		// ★ A CONNECTION THAT OPENED IS NOT A CONNECTOR FOUND. The Edge asked may reach the destination some
		// other way, and one of a release that does not answer the question may have dialled it directly. Only
		// its word that the flow went into a connector's tunnel counts; anything else is closed and passed over.
		c, err := openOverALinkWith(open, ctx, session, destination, port, tenantID)
		done <- result{c, err}
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.conn, r.err
	case <-timer.C:
		go func() {
			if r := <-done; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, fmt.Errorf("no answer within %s", limit)
	case <-ctx.Done():
		go func() {
			if r := <-done; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func peerSessionsFor(peerEdges PeerEdgeProvider, region string) []*tunnel.Session {
	if multi, ok := peerEdges.(interface {
		PeerEdgesFor(string) []*tunnel.Session
	}); ok {
		return multi.PeerEdgesFor(region)
	}
	if s, ok := peerEdges.PeerEdgeFor(region); ok && s != nil {
		return []*tunnel.Session{s}
	}
	return nil
}

// openThroughTheRegionThatCarried tries the region remembered for this destination, before the catalogue's
// answer. It returns nil when nothing is remembered, the region may no longer be used, or it does not carry.
func openThroughTheRegionThatCarried(ctx context.Context, peerEdges PeerEdgeProvider, localRegion string, allowedRegions []string, destination string, port int, tenantID string) net.Conn {
	if peerEdges == nil {
		return nil
	}
	region := regionThatCarried(tenantID, destination, time.Now())
	if region == "" || (len(allowedRegions) > 0 && !ContainsRegionFold(allowedRegions, region)) {
		return nil
	}
	for _, session := range peerSessionsFor(peerEdges, region) {
		if conn, err := openWithin(ctx, session, destination, port, tenantID, askAnotherRegionWithin); err == nil && conn != nil {
			// ★ WHILE IT CARRIES, IT IS REMEMBERED (measured 2026-11-18). Two minutes after a region's machine
			// lost power the memory ran out, on the second; the record still named the lost region, whose
			// machine was just then starting and held nothing yet, and for fifty seconds every flow went the
			// recorded way first and waited there. A region that carried this flow is as good an answer now
			// as it was two minutes ago. The memory ends when that region stops carrying — the lines below —
			// which is also how a connector that went home is found there again.
			rememberRegionThatCarried(tenantID, destination, region, time.Now())
			return conn
		}
	}
	forgetRegionThatCarried(tenantID, destination)
	return nil
}

// openThroughAnotherRegion offers the flow to the Edges of the regions this node has not tried: every region it
// holds a link to, inside the organization's boundary, other than its own and the ones the candidates are
// recorded in. It returns the connection and the region that carried it, or nil.
func openThroughAnotherRegion(ctx context.Context, peerEdges PeerEdgeProvider, localRegion string, allowedRegions []string, candidates []model.ConnectorRegistration, destination string, port int, tenantID string) (net.Conn, string) {
	lister, ok := peerEdges.(PeerRegionLister)
	if peerEdges == nil || !ok {
		return nil, ""
	}
	// ★ EVERY EDGE THIS NODE HOLDS A LINK TO IS ASKED, ITS OWN REGION'S INCLUDED. A connector that lost its
	// door may have come to another Edge of this very region; and a region the record names holds more than
	// one Edge, of which the ordinary way tried the first it was given. Asking one again costs a refusal. The
	// regions the record does not name are asked first, since those are where it has not looked at all.
	recorded := map[string]bool{strings.ToLower(strings.TrimSpace(localRegion)): true}
	for _, candidate := range candidates {
		recorded[strings.ToLower(strings.TrimSpace(connectorRegionForDecision(candidate)))] = true
	}
	seen := map[string]bool{}
	var regions, again []string
	for _, region := range lister.PeerRegions() {
		key := strings.ToLower(strings.TrimSpace(region))
		if key == "" || seen[key] {
			continue
		}
		// ★ THE BOUNDARY IS APPLIED BEFORE ANYTHING IS OFFERED. An organization pinned to some regions is not
		// asked about in the others, whatever holds a tunnel there.
		if len(allowedRegions) > 0 && !ContainsRegionFold(allowedRegions, key) {
			continue
		}
		seen[key] = true
		if recorded[key] {
			again = append(again, key)
		} else {
			regions = append(regions, key)
		}
	}
	sort.Strings(regions)
	sort.Strings(again)
	regions = append(regions, again...)
	for _, region := range regions {
		for _, session := range peerSessionsFor(peerEdges, region) {
			conn, err := openWithin(ctx, session, destination, port, tenantID, askAnotherRegionWithin)
			if err != nil || conn == nil {
				continue
			}
			rememberRegionThatCarried(tenantID, destination, region, time.Now())
			log.Printf("connector_found_in_another_region host=%q region=%q this_region=%q — the deployment's "+
				"record of where the connector fronting this is attached did not carry the flow, and the Edge of "+
				"this region did; it is tried first from here for %s", destination, region, localRegion, anotherRegionRememberedFor)
			return conn, region
		}
	}
	return nil, ""
}
