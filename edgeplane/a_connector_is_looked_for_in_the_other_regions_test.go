package edgeplane

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tunnel"
)

// The links this Edge holds, by region, and which of them carry the flow.
type linksForTest struct {
	sessions map[string]*tunnel.Session
}

func (l linksForTest) PeerEdgeFor(region string) (*tunnel.Session, bool) {
	s, ok := l.sessions[strings.ToLower(strings.TrimSpace(region))]
	return s, ok
}

func (l linksForTest) PeerRegions() []string {
	var out []string
	for region := range l.sessions {
		out = append(out, region)
	}
	return out
}

type noLocalTunnels struct{}

func (noLocalTunnels) Get(string) (*tunnel.Session, bool) { return nil, false }

// offeredTo stands in for opening a flow over a link: the Edge of each region carries or refuses, and every
// offer is written down.
func offeredTo(t *testing.T, links linksForTest, carries map[string]bool, slow map[string]time.Duration) *[]string {
	t.Helper()
	var mu sync.Mutex
	offered := &[]string{}
	regionOf := map[*tunnel.Session]string{}
	for region, s := range links.sessions {
		regionOf[s] = region
	}
	saved, savedSaying := openOverSession, openOverSessionSaying
	open := func(ctx context.Context, session *tunnel.Session, host string, port int, tenantID string) (net.Conn, error) {
		region := regionOf[session]
		mu.Lock()
		*offered = append(*offered, region)
		mu.Unlock()
		if d := slow[region]; d > 0 {
			time.Sleep(d)
		}
		if !carries[region] {
			return nil, errors.New("connector fronts destination but has no live tunnel on this node")
		}
		mine, theirs := net.Pipe()
		t.Cleanup(func() { mine.Close(); theirs.Close() })
		return mine, nil
	}
	openOverSession = open
	openOverSessionSaying = func(ctx context.Context, session *tunnel.Session, host string, port int, tenantID string) (net.Conn, bool, error) {
		c, err := open(ctx, session, host, port, tenantID)
		if err != nil {
			return nil, false, err
		}
		closedMu.Lock()
		unsaid := answersWithoutSaying[regionOf[session]]
		closedMu.Unlock()
		if unsaid {
			c = &closeNoted{Conn: c, region: regionOf[session]}
			return c, false, nil
		}
		return c, true, nil
	}
	t.Cleanup(func() {
		openOverSessionSaying = savedSaying
		closedMu.Lock()
		answersWithoutSaying, closedWithoutSaying = map[string]bool{}, nil
		closedMu.Unlock()
		openOverSession = saved
		regionsThatCarried.Range(func(k, _ any) bool { regionsThatCarried.Delete(k); return true })
	})
	return offered
}

func threeRegions() linksForTest {
	return linksForTest{sessions: map[string]*tunnel.Session{"region-a": {}, "region-b": {}}}
}

// This Edge is region-c. The deployment's record says the connector is in region-a; it moved to region-b and
// nothing leads, so nobody has said so.
func dialFromRegionC(links linksForTest, allowed []string) func(ctx context.Context) (net.Conn, error) {
	recorded := model.ConnectorRegistration{ID: "conn-x", TenantID: "tenant_x", EdgeRegionID: "region-a"}
	resolve := func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
		return recorded, true, nil
	}
	residency := ResidencyResolver(func(string) ([]string, error) { return allowed, nil })
	dial := ConnectorEgressDialContextWithCandidates(
		func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("dialled directly") },
		resolve, nil, noLocalTunnels{}, "tenant_x", "region-c", residency, links, nil)
	return func(ctx context.Context) (net.Conn, error) { return dial(ctx, "tcp", "10.55.1.31:8101") }
}

// Measured 2026-11-17: with no control plane leading, the Edges of one region went on sending flows to the region
// a connector had left, for fifteen minutes, while it was attached one region away.
func TestAFlowIsCarriedByTheRegionThatHoldsTheConnector(t *testing.T) {
	links := threeRegions()
	offered := offeredTo(t, links, map[string]bool{"region-b": true}, nil)
	dial := dialFromRegionC(links, nil)

	conn, err := dial(context.Background())
	if err != nil || conn == nil {
		t.Fatalf("the flow was refused although the Edge of region-b holds the connector: %v", err)
	}
	if got := strings.Join(*offered, ","); got != "region-a,region-b" {
		t.Errorf("offered to %q, want the recorded region first and then the other one", got)
	}

	// The flows that follow do not walk the dead end again.
	*offered = nil
	if conn, err := dial(context.Background()); err != nil || conn == nil {
		t.Fatalf("the next flow was refused: %v", err)
	}
	if got := strings.Join(*offered, ","); got != "region-b" {
		t.Errorf("the next flow was offered to %q, want the region that carried the last one, first and only", got)
	}
}

// Residency beats availability. An organization pinned to two regions is not asked about in the third, whatever
// holds a tunnel there.
func TestARegionOutsideTheOrganizationsBoundaryIsNeverAsked(t *testing.T) {
	links := threeRegions()
	offered := offeredTo(t, links, map[string]bool{"region-b": true}, nil)
	dial := dialFromRegionC(links, []string{"region-a", "region-c"})

	if conn, err := dial(context.Background()); err == nil || conn != nil {
		t.Fatal("a flow was carried through a region outside the organization's boundary")
	}
	for _, region := range *offered {
		if region == "region-b" {
			t.Fatal("the flow was offered to a region outside the organization's boundary")
		}
	}
}

func TestWhenNoRegionCarriesTheFlowItIsRefusedAsBefore(t *testing.T) {
	links := threeRegions()
	offered := offeredTo(t, links, map[string]bool{}, nil)
	dial := dialFromRegionC(links, nil)
	if conn, err := dial(context.Background()); err == nil || conn != nil {
		t.Fatal("a flow nothing could carry was not refused")
	}
	// The recorded region is asked again, last: it may hold more Edges than the one the ordinary way tried.
	if got := strings.Join(*offered, ","); got != "region-a,region-b,region-a" {
		t.Errorf("offered to %q, want the recorded region, the other one, and the recorded one once more", got)
	}
	if regionThatCarried("tenant_x", "10.55.1.31", time.Now()) != "" {
		t.Error("a region was remembered although none carried the flow")
	}
}

// A region whose machine is gone answers nothing. It is not waited for longer than it is given.
func TestARegionThatDoesNotAnswerIsNotWaitedFor(t *testing.T) {
	saved := askAnotherRegionWithin
	askAnotherRegionWithin = 100 * time.Millisecond
	t.Cleanup(func() { askAnotherRegionWithin = saved })
	links := linksForTest{sessions: map[string]*tunnel.Session{"region-a": {}, "region-b": {}, "region-d": {}}}
	// region-a is where the record points, and it refuses at once; region-b is silent; region-d holds the connector.
	offeredTo(t, links, map[string]bool{"region-b": true, "region-d": true}, map[string]time.Duration{"region-b": 2 * time.Second})
	dial := dialFromRegionC(links, nil)
	began := time.Now()
	conn, err := dial(context.Background())
	if err != nil || conn == nil {
		t.Fatalf("the flow was refused although region-d holds the connector: %v", err)
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("the flow waited %s for a region that did not answer, want about the 100ms it was given", took)
	}
	if got := regionThatCarried("tenant_x", "10.55.1.31", time.Now()); got != "region-d" {
		t.Errorf("remembered %q, want the region that carried the flow", got)
	}
}

// What is remembered is a hint for a short while, and it is dropped the moment it stops being true.
func TestTheRememberedRegionIsDroppedWhenItStopsCarrying(t *testing.T) {
	links := threeRegions()
	carries := map[string]bool{"region-b": true}
	offered := offeredTo(t, links, carries, nil)
	dial := dialFromRegionC(links, nil)
	if _, err := dial(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The connector went home: region-a carries again and region-b no longer does.
	carries["region-b"], carries["region-a"] = false, true
	*offered = nil
	if conn, err := dial(context.Background()); err != nil || conn == nil {
		t.Fatalf("the flow was refused after the connector went back: %v", err)
	}
	if got := strings.Join(*offered, ","); got != "region-b,region-a" {
		t.Errorf("offered to %q, want the remembered region once and then the recorded one", got)
	}
	if regionThatCarried("tenant_x", "10.55.1.31", time.Now()) != "" {
		t.Error("the region that stopped carrying is still remembered")
	}
}

func TestTheRememberedRegionIsForgottenAfterItsTime(t *testing.T) {
	t.Cleanup(func() { regionsThatCarried.Range(func(k, _ any) bool { regionsThatCarried.Delete(k); return true }) })
	regionsThatCarried.Store(carriedKey("tenant_x", "10.55.1.31"), carriedElsewhere{region: "region-b", at: time.Now().Add(-anotherRegionRememberedFor - time.Second)})
	if got := regionThatCarried("tenant_x", "10.55.1.31", time.Now()); got != "" {
		t.Errorf("a region is still remembered after its time: %q", got)
	}
}

// Regions whose Edge opens a connection and does not say a connector carried it — one that reached the
// destination some other way, or one of a release that does not answer the question.
var (
	answersWithoutSaying = map[string]bool{}
	closedWithoutSaying  []string
	closedMu             sync.Mutex
)

type closeNoted struct {
	net.Conn
	region string
}

func (c *closeNoted) Close() error {
	closedMu.Lock()
	closedWithoutSaying = append(closedWithoutSaying, c.region)
	closedMu.Unlock()
	return c.Conn.Close()
}

// Found in review: the Edge that was asked could dial the destination directly, and the Edge that asked took
// the open connection for a connector it had found — and sent the organization's flows there for two minutes.
func TestAConnectionThatOpenedIsNotAConnectorFound(t *testing.T) {
	links := linksForTest{sessions: map[string]*tunnel.Session{"region-a": {}, "region-b": {}, "region-d": {}}}
	offered := offeredTo(t, links, map[string]bool{"region-b": true, "region-d": true}, nil)
	closedMu.Lock()
	answersWithoutSaying["region-b"] = true
	closedMu.Unlock()
	dial := dialFromRegionC(links, nil)

	conn, err := dial(context.Background())
	if err != nil || conn == nil {
		t.Fatalf("the flow was refused although region-d holds the connector: %v", err)
	}
	if _, wrong := conn.(*closeNoted); wrong {
		t.Fatal("the flow was handed the connection of an Edge that did not say a connector carried it")
	}
	if got := regionThatCarried("tenant_x", "10.55.1.31", time.Now()); got != "region-d" {
		t.Fatalf("remembered %q, want the region whose Edge said a connector carried the flow", got)
	}
	closedMu.Lock()
	closed := strings.Join(closedWithoutSaying, ",")
	closedMu.Unlock()
	if closed != "region-b" {
		t.Errorf("connections closed for want of that word: %q, want the one from region-b", closed)
	}
	if got := strings.Join(*offered, ","); !strings.Contains(got, "region-b") || !strings.Contains(got, "region-d") {
		t.Errorf("offered to %q", got)
	}

	// And when the only Edge that opens anything does not say so, the flow is refused, and nothing is remembered.
	regionsThatCarried.Range(func(k, _ any) bool { regionsThatCarried.Delete(k); return true })
	links = threeRegions()
	offeredTo(t, links, map[string]bool{"region-b": true}, nil)
	closedMu.Lock()
	answersWithoutSaying["region-b"] = true
	closedMu.Unlock()
	if conn, err := dialFromRegionC(links, nil)(context.Background()); err == nil || conn != nil {
		t.Fatal("a flow was carried by an Edge that did not say a connector carried it")
	}
	if regionThatCarried("tenant_x", "10.55.1.31", time.Now()) != "" {
		t.Error("a region was remembered although none said a connector carried the flow")
	}
}

// Found in review: a connector that came to another Edge of this node's own region was never asked for.
func TestAnotherEdgeOfThisRegionIsAskedToo(t *testing.T) {
	links := linksForTest{sessions: map[string]*tunnel.Session{"region-a": {}, "region-b": {}, "region-c": {}}}
	offered := offeredTo(t, links, map[string]bool{"region-c": true}, nil)
	conn, err := dialFromRegionC(links, nil)(context.Background())
	if err != nil || conn == nil {
		t.Fatalf("the flow was refused although another Edge of this region holds the connector: %v (offered to %v)", err, *offered)
	}
	if got := regionThatCarried("tenant_x", "10.55.1.31", time.Now()); got != "region-c" {
		t.Errorf("remembered %q", got)
	}
}

// Found in review: an entry was only ever looked at when its own destination was asked for again.
func TestWhatIsRememberedIsClearedAwayWithoutBeingAskedFor(t *testing.T) {
	t.Cleanup(func() {
		regionsThatCarried.Range(func(k, _ any) bool { regionsThatCarried.Delete(k); return true })
		regionsLastSwept.Store(0)
	})
	regionsLastSwept.Store(0)
	long := time.Now().Add(-3 * anotherRegionRememberedFor)
	for i := 0; i < 500; i++ {
		regionsThatCarried.Store(carriedKey("tenant_x", "10.9.0."+strings.Repeat("1", i%3+1)+string(rune('a'+i%26))+string(rune('a'+i/26))), carriedElsewhere{region: "region-b", at: long})
	}
	rememberRegionThatCarried("tenant_x", "10.55.1.31", "region-b", time.Now())
	n := 0
	regionsThatCarried.Range(func(_, _ any) bool { n++; return true })
	if n != 1 {
		t.Fatalf("%d entries are kept after their time, want only the one just made", n)
	}
}

type directDialNoted struct{ dialled *int }

func (d directDialNoted) OpenTCPConnection(context.Context, NetworkExtensionRuntimeCopyTCPRoute) (io.ReadWriteCloser, error) {
	*d.dialled++
	mine, theirs := net.Pipe()
	_ = theirs.Close()
	return mine, nil
}

// The Edge that is asked. A flow relayed to it is a connector's: with none here for it, it is refused, and
// never dialled from this Edge directly — which is how a destination also reachable some other way answered
// in a connector's place.
func TestARelayedFlowIsNeverDialledDirectly(t *testing.T) {
	route := NetworkExtensionRuntimeCopyTCPRoute{Host: "app.example.com", Port: 443, SNI: "app.example.com", TenantID: "tenant_x"}
	for name, resolve := range map[string]ConnectorResolveFunc{
		"no connector is registered for the destination": func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
			return model.ConnectorRegistration{}, false, nil
		},
		"the registry cannot be asked": func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
			return model.ConnectorRegistration{}, false, errors.New("registry unavailable")
		},
	} {
		dialled := 0
		relayed := ConnectorEgressDialer{ResolveConnector: resolve, Tunnels: noLocalTunnels{}, TenantID: "tenant_x", LocalRegion: "region-b",
			Direct: directDialNoted{&dialled}, ConnectorOnly: true}
		if conn, err := relayed.OpenTCPConnection(context.Background(), route); err == nil || conn != nil || !errors.Is(err, errNoConnectorHere) {
			t.Errorf("%s: a relayed flow was answered with %v, %v; want a refusal", name, conn, err)
		}
		if dialled != 0 {
			t.Errorf("%s: a relayed flow was dialled directly", name)
		}
		if !relayed.CarriesOnlyThroughConnectors() {
			t.Errorf("%s: the dialer does not say it carries only through connectors", name)
		}
		// A flow of this Edge's own devices is dialled directly exactly as before.
		own := relayed
		own.ConnectorOnly = false
		if conn, err := own.OpenTCPConnection(context.Background(), route); err != nil || conn == nil || dialled != 1 {
			t.Errorf("%s: a flow of this Edge's own was answered %v, %v after %d direct dials", name, conn, err, dialled)
		}
	}
}

// Measured 2026-11-18: the memory ran out two minutes after a region was lost, while the record still named it,
// and every flow went the recorded way first again. A region is remembered for as long as it goes on carrying.
func TestARegionThatGoesOnCarryingGoesOnBeingRemembered(t *testing.T) {
	links := threeRegions()
	offered := offeredTo(t, links, map[string]bool{"region-b": true}, nil)
	dial := dialFromRegionC(links, nil)
	if _, err := dial(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Nearly at the end of its time, it carries another flow.
	almost := time.Now().Add(-anotherRegionRememberedFor + time.Second)
	regionsThatCarried.Store(carriedKey("tenant_x", "10.55.1.31"), carriedElsewhere{region: "region-b", at: almost})
	*offered = nil
	if _, err := dial(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*offered, ","); got != "region-b" {
		t.Fatalf("offered to %q, want the remembered region only", got)
	}
	v, ok := regionsThatCarried.Load(carriedKey("tenant_x", "10.55.1.31"))
	if !ok || !v.(carriedElsewhere).at.After(almost.Add(time.Minute)) {
		t.Fatal("a region that just carried a flow is about to be forgotten")
	}
}

// Two connectors front the destination, recorded in region-a and region-b. Both ways a flow is opened are
// returned: the one a device's undecrypted flow takes, and the one a decrypted flow takes.
func bothWaysFromRegionC(links linksForTest) map[string]func(context.Context) (any, error) {
	inA := model.ConnectorRegistration{ID: "conn-a", TenantID: "tenant_x", EdgeRegionID: "region-a"}
	inB := model.ConnectorRegistration{ID: "conn-b", TenantID: "tenant_x", EdgeRegionID: "region-b"}
	resolve := func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
		return inA, true, nil
	}
	list := func(context.Context, string, string, string) ([]model.ConnectorRegistration, error) {
		return []model.ConnectorRegistration{inA, inB}, nil
	}
	everywhere := ResidencyResolver(func(string) ([]string, error) { return nil, nil })
	eligible := func(string) bool { return true }
	decrypted := ConnectorEgressDialContextWithCandidates(
		func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("dialled directly") },
		resolve, list, noLocalTunnels{}, "tenant_x", "region-c", everywhere, links, eligible)
	undecrypted := ConnectorEgressDialer{ResolveConnector: resolve, ListConnectors: list, Tunnels: noLocalTunnels{}, TenantID: "tenant_x",
		LocalRegion: "region-c", Residency: everywhere, PeerEdges: links, MeshEligible: eligible}
	return map[string]func(context.Context) (any, error){
		"a decrypted flow": func(ctx context.Context) (any, error) { return decrypted(ctx, "tcp", "app.example.com:443") },
		"an undecrypted flow": func(ctx context.Context) (any, error) {
			return undecrypted.OpenTCPConnection(ctx, NetworkExtensionRuntimeCopyTCPRoute{Host: "app.example.com", Port: 443, SNI: "app.example.com", TenantID: "tenant_x"})
		},
	}
}

// Found in the second review. The ordinary way — the region the record names — took any connection that opened.
// An Edge there of a release that dials directly answered in the connector's place, and the Edge beside it that
// held a tunnel was never tried.
func TestTheRecordedRegionIsAskedTheSameQuestion(t *testing.T) {
	for name := range bothWaysFromRegionC(threeRegions()) {
		links := threeRegions()
		offered := offeredTo(t, links, map[string]bool{"region-a": true, "region-b": true}, nil)
		closedMu.Lock()
		answersWithoutSaying["region-a"] = true
		closedMu.Unlock()
		conn, err := bothWaysFromRegionC(links)[name](context.Background())
		if err != nil || conn == nil {
			t.Fatalf("%s: refused although the Edge of region-b says a connector carries it: %v", name, err)
		}
		if _, wrong := conn.(*closeNoted); wrong {
			t.Fatalf("%s: handed the connection of an Edge that did not say a connector carried it", name)
		}
		if got := strings.Join(*offered, ","); got != "region-a,region-b" {
			t.Errorf("%s: offered to %q, want the recorded region and then the one that says so", name, got)
		}
		closedMu.Lock()
		closed := strings.Join(closedWithoutSaying, ",")
		closedMu.Unlock()
		if closed != "region-a" {
			t.Errorf("%s: connections closed for want of that word: %q, want the one from region-a", name, closed)
		}
		regionsThatCarried.Range(func(k, _ any) bool { regionsThatCarried.Delete(k); return true })
		closedMu.Lock()
		answersWithoutSaying, closedWithoutSaying = map[string]bool{}, nil
		closedMu.Unlock()
	}
}

// Decided 2026-11-18: a way that cannot be confirmed is not used. With every Edge that opens anything saying
// nothing — the recorded region's Edge of the earlier release, and the Edge that could have said so silent or
// holding nothing — the flow is refused, and nothing is opened a second time.
func TestAFlowNoEdgeConfirmsIsRefused(t *testing.T) {
	saved := askAnotherRegionWithin
	askAnotherRegionWithin = 100 * time.Millisecond
	t.Cleanup(func() { askAnotherRegionWithin = saved })
	for name := range bothWaysFromRegionC(threeRegions()) {
		for scene, slow := range map[string]map[string]time.Duration{
			"the other Edge holds nothing":                  nil,
			"the other Edge answers late and holds nothing": {"region-b": 300 * time.Millisecond},
		} {
			links := threeRegions()
			offeredTo(t, links, map[string]bool{"region-a": true}, slow)
			closedMu.Lock()
			answersWithoutSaying["region-a"] = true
			closedMu.Unlock()
			conn, err := bothWaysFromRegionC(links)[name](context.Background())
			if err == nil || conn != nil {
				t.Errorf("%s, %s: carried by an Edge that did not say a connector carried it", name, scene)
			}
			// Let an Edge that answers late finish before the next scene replaces what it reads.
			time.Sleep(400 * time.Millisecond)
			closedMu.Lock()
			for _, region := range closedWithoutSaying {
				if region != "region-a" {
					t.Errorf("%s, %s: unexpected connection closed from %s", name, scene, region)
				}
			}
			answersWithoutSaying, closedWithoutSaying = map[string]bool{}, nil
			closedMu.Unlock()
			regionsThatCarried.Range(func(k, _ any) bool { regionsThatCarried.Delete(k); return true })
		}
	}
}

// A connector whose tunnel this node holds itself carries the flow with nobody's word needed.
func TestAConnectorThisNodeHoldsNeedsNobodysWord(t *testing.T) {
	own := &tunnel.Session{}
	links := linksForTest{sessions: map[string]*tunnel.Session{"region-a": {}}}
	saved, savedSaying := openOverSession, openOverSessionSaying
	t.Cleanup(func() { openOverSession, openOverSessionSaying = saved, savedSaying })
	opened := 0
	openOverSession = func(_ context.Context, session *tunnel.Session, _ string, _ int, _ string) (net.Conn, error) {
		if session != own {
			t.Errorf("opened over something that is not the connector's own tunnel")
		}
		opened++
		mine, theirs := net.Pipe()
		t.Cleanup(func() { mine.Close(); theirs.Close() })
		return mine, nil
	}
	openOverSessionSaying = func(context.Context, *tunnel.Session, string, int, string) (net.Conn, bool, error) {
		t.Errorf("a link to another Edge was asked although this node holds the connector")
		return nil, false, errors.New("not expected")
	}
	here := model.ConnectorRegistration{ID: "conn-here", TenantID: "tenant_x", EdgeRegionID: "region-c"}
	resolve := func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
		return here, true, nil
	}
	everywhere := ResidencyResolver(func(string) ([]string, error) { return nil, nil })
	holds := tunnelsHolding{"conn-here": own}
	decrypted := ConnectorEgressDialContextWithCandidates(
		func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("dialled directly") },
		resolve, nil, holds, "tenant_x", "region-c", everywhere, links, nil)
	if conn, err := decrypted(context.Background(), "tcp", "app.example.com:443"); err != nil || conn == nil {
		t.Fatalf("a decrypted flow through this node's own connector was refused: %v", err)
	}
	undecrypted := ConnectorEgressDialer{ResolveConnector: resolve, Tunnels: holds, TenantID: "tenant_x", LocalRegion: "region-c", Residency: everywhere, PeerEdges: links}
	if conn, err := undecrypted.OpenTCPConnection(context.Background(), NetworkExtensionRuntimeCopyTCPRoute{Host: "app.example.com", Port: 443, SNI: "app.example.com", TenantID: "tenant_x"}); err != nil || conn == nil {
		t.Fatalf("an undecrypted flow through this node's own connector was refused: %v", err)
	}
	if opened != 2 {
		t.Fatalf("opened %d times over the connector's own tunnel, want once for each flow", opened)
	}
}

type tunnelsHolding map[string]*tunnel.Session

func (h tunnelsHolding) Get(id string) (*tunnel.Session, bool) { s, ok := h[id]; return s, ok }

// Found in the second review: what the last outage left behind stayed until the next one.
func TestOrdinaryTrafficClearsAwayWhatAnOutageLeft(t *testing.T) {
	t.Cleanup(func() {
		regionsThatCarried.Range(func(k, _ any) bool { regionsThatCarried.Delete(k); return true })
		regionsLastSwept.Store(0)
	})
	long := time.Now().Add(-3 * anotherRegionRememberedFor)
	regionsThatCarried.Store(carriedKey("tenant_x", "10.9.9.9"), carriedElsewhere{region: "region-b", at: long})
	regionsLastSwept.Store(long.UnixNano())
	// A flow to some other destination, carried the ordinary way.
	_ = regionThatCarried("tenant_x", "10.1.1.1", time.Now())
	n := 0
	regionsThatCarried.Range(func(_, _ any) bool { n++; return true })
	if n != 0 {
		t.Fatalf("%d entries past their time remain after ordinary traffic", n)
	}
}

// Found in the third review: with no link to the region the record names, another Edge of this node's own region
// that opens a connection and says nothing is not used.
func TestAnEdgeOfAnotherRegionIsNotUsedWithoutItsWord(t *testing.T) {
	for name := range bothWaysFromRegionC(threeRegions()) {
		links := linksForTest{sessions: map[string]*tunnel.Session{"region-b": {}, "region-c": {}}}
		offeredTo(t, links, map[string]bool{"region-c": true}, nil)
		closedMu.Lock()
		answersWithoutSaying["region-c"] = true
		closedMu.Unlock()
		conn, err := bothWaysFromRegionC(links)[name](context.Background())
		if err == nil || conn != nil {
			t.Errorf("%s: carried by an Edge of this node's own region that did not say a connector carried it", name)
		}
		regionsThatCarried.Range(func(k, _ any) bool { regionsThatCarried.Delete(k); return true })
		closedMu.Lock()
		answersWithoutSaying, closedWithoutSaying = map[string]bool{}, nil
		closedMu.Unlock()
	}
}
