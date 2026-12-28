package edgeplane

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tunnel"
)

type countingDialer struct{ dialled int }

func (d *countingDialer) OpenTCPConnection(context.Context, NetworkExtensionRuntimeCopyTCPRoute) (io.ReadWriteCloser, error) {
	d.dialled++
	return nil, errors.New("dialled")
}

// The route layer is asked again when a flow is carried. A flow goes the way it was decided to go, by the Site that
// carried its destination then, or not at all, on each of the three ways out; and a request in a connection to a
// registered address goes to that address.
func TestAFlowIsCarriedAsItWasDecided(t *testing.T) {
	const private, public, address, moved = "app.inside.example", "site.example", "10.0.0.5", "moved.inside.example"
	resolve := func(_ context.Context, _, destination, _ string) (model.ConnectorRegistration, bool, error) {
		switch destination {
		case "unknown.example":
			return model.ConnectorRegistration{}, false, errors.New("cannot be asked")
		case moved:
			return model.ConnectorRegistration{ID: "c2", ConnectorGroupID: "branch"}, true, nil
		}
		return model.ConnectorRegistration{ID: "c", ConnectorGroupID: "hq"}, destination == private || destination == address, nil
	}
	for name, tc := range map[string]struct {
		by          Carriage
		site        string
		host, to    string
		sni         string
		refused     error
		byConnector bool
	}{
		"direct, now private":                  {CarryDirectly, "", private, "", private, errDecidedAsInternetAccess, false},
		"direct":                               {CarryDirectly, "", public, "", public, nil, false},
		"direct, asks for a private name":      {CarryDirectly, "", public, "", private, nil, false},
		"direct, routes unknown":               {CarryDirectly, "", "unknown.example", "", "", nil, false},
		"private":                              {CarryByConnector, "hq", private, "", private, nil, true},
		"private, no longer carried":           {CarryByConnector, "hq", public, "", public, errDecidedAsConnectorAccess, false},
		"private, routes unknown":              {CarryByConnector, "hq", "unknown.example", "", "", errDecidedAsConnectorAccess, false},
		"private, another Site carries it now": {CarryByConnector, "hq", moved, "", moved, errCarriedByAnotherSite, false},
		"private, no Site was settled":         {CarryByConnector, "", private, "", private, errCarriedByAnotherSite, false},
		"a registered address":                 {CarryByConnector, "hq", public, address, public, nil, true},
		"undecided, as the name it states":     {CarriageUndecided, "", private, "", private, nil, true},
	} {
		carried := Carried{By: tc.by, To: tc.to, Site: tc.site}
		ctx := WithCarriage(context.Background(), carried)
		connector, broker, direct := &markerTransport{}, &markerTransport{}, &countingDialer{}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+tc.host+"/", nil)
		_, tripErr := NewConnectorOrBrokerRoundTripper(resolve, "t", connector, broker).RoundTrip(req)
		opened := tc.host
		if tc.to != "" {
			opened = tc.to
		}
		_, routeErr := ConnectorEgressDialer{ResolveConnector: resolve, Tunnels: noLocalTunnels{}, TenantID: "t", Direct: direct}.
			OpenTCPConnection(ctx, NetworkExtensionRuntimeCopyTCPRoute{Host: opened, SNI: tc.sni, Port: 443, Carriage: Carried{By: tc.by, Site: tc.site}})
		based := 0
		_, dialErr := ConnectorEgressDialContext(func(context.Context, string, string) (net.Conn, error) { based++; return nil, errors.New("dialled") },
			resolve, noLocalTunnels{}, "t", "", nil, nil, nil)(ctx, "tcp", tc.host+":443")
		for way, err := range map[string]error{"request": tripErr, "connection": routeErr, "dial": dialErr} {
			got := errors.Is(err, errDecidedAsInternetAccess) || errors.Is(err, errDecidedAsConnectorAccess) || errors.Is(err, errCarriedByAnotherSite)
			if got != (tc.refused != nil) || got && !errors.Is(err, tc.refused) {
				t.Errorf("%s, %s: %v", name, way, err)
			}
		}
		directly := tc.refused == nil && !tc.byConnector
		if connector.used != tc.byConnector || broker.used != directly || (based > 0) != directly || (direct.dialled > 0) != directly {
			t.Errorf("%s: connector %v, broker %v, dialled %d %d", name, connector.used, broker.used, based, direct.dialled)
		}
	}
}

type askedTunnels struct{ asked []string }

func (a *askedTunnels) Get(id string) (*tunnel.Session, bool) {
	a.asked = append(a.asked, id)
	return nil, false
}

// A Site's Connectors stand in for each other. Another Site's that fronts the same destination is not tried, on the
// first look or after a Connector has moved.
func TestOnlyTheSitesOwnConnectorsAreTried(t *testing.T) {
	hq, partner, branch := model.ConnectorRegistration{ID: "c1", ConnectorGroupID: "hq"}, model.ConnectorRegistration{ID: "c2", ConnectorGroupID: "hq"},
		model.ConnectorRegistration{ID: "c3", ConnectorGroupID: "branch"}
	resolve := func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
		return hq, true, nil
	}
	list := func(context.Context, string, string, string) ([]model.ConnectorRegistration, error) {
		return []model.ConnectorRegistration{branch, hq, partner}, nil
	}
	carried := Carried{By: CarryByConnector, Site: "hq"}
	ctx := WithCarriage(context.Background(), carried)
	dialled, opened := &askedTunnels{}, &askedTunnels{}
	if _, err := ConnectorEgressDialContextWithCandidates(nil, resolve, list, dialled, "t", "", nil, nil, nil)(ctx, "tcp", "app.inside.example:443"); err == nil {
		t.Fatal("carried with no tunnel")
	}
	if _, err := (ConnectorEgressDialer{ResolveConnector: resolve, ListConnectors: list, Tunnels: opened, TenantID: "t"}).
		OpenTCPConnection(ctx, NetworkExtensionRuntimeCopyTCPRoute{Host: "app.inside.example", Port: 443, Carriage: carried}); err == nil {
		t.Fatal("carried with no tunnel")
	}
	for way, tunnels := range map[string]*askedTunnels{"dial": dialled, "connection": opened} {
		if !slices.Contains(tunnels.asked, "c1") || !slices.Contains(tunnels.asked, "c2") || slices.Contains(tunnels.asked, "c3") {
			t.Errorf("%s: tried %v, want both Connectors of the Site and no other", way, tunnels.asked)
		}
	}
}

type movingTunnels struct {
	askedTunnels
	waited int
}

func (m *movingTunnels) AwaitConnectorMove(context.Context, string) bool {
	m.waited++
	return m.waited == 1
}

// A flow that waited for its Connector to move is carried by the Site it was decided for, or not at all: when the route
// layer's answer after the wait is another Site's Connector, the wait was not for that.
func TestAFlowThatWaitedIsNotCarriedByAnotherSite(t *testing.T) {
	carried := Carried{By: CarryByConnector, Site: "hq"}
	ctx := WithCarriage(context.Background(), carried)
	for _, way := range []string{"dial", "connection"} {
		looked, tunnels := 0, &movingTunnels{}
		resolve := func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
			if looked++; looked == 1 {
				return model.ConnectorRegistration{ID: "c1", ConnectorGroupID: "hq"}, true, nil
			}
			return model.ConnectorRegistration{ID: "c3", ConnectorGroupID: "branch"}, true, nil
		}
		var err error
		if way == "dial" {
			_, err = ConnectorEgressDialContext(nil, resolve, tunnels, "t", "", nil, nil, nil)(ctx, "tcp", "app.inside.example:443")
		} else {
			_, err = ConnectorEgressDialer{ResolveConnector: resolve, Tunnels: tunnels, TenantID: "t"}.
				OpenTCPConnection(ctx, NetworkExtensionRuntimeCopyTCPRoute{Host: "app.inside.example", Port: 443, Carriage: carried})
		}
		if !errors.Is(err, errCarriedByAnotherSite) || tunnels.waited != 1 || slices.Contains(tunnels.asked, "c3") {
			t.Errorf("%s: %v, waited %d, tried %v", way, err, tunnels.waited, tunnels.asked)
		}
	}
}
