package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/tunnel"
)

// edgeYAsking is an Edge in region-y whose record says the connector is in region-a, to which it holds no
// link, and which holds a link to an Edge in region-x.
func edgeYAsking(t *testing.T, ctx context.Context, x edgeplane.ConnectorEgressDialer) (edgeplane.ConnectorEgressDialer, *recordingDirectDialer) {
	t.Helper()
	peerXRaw, peerYRaw := net.Pipe()
	t.Cleanup(func() { peerXRaw.Close(); peerYRaw.Close() })
	go func() {
		_ = serveMeshIngressTunnel(ctx, tunnel.NewInProcessConn(peerXRaw, false), x, "tenant-a", nil)
	}()
	peers := tunnel.NewManager()
	peerSession, _ := peers.Register("peer_region-x", "tun-peer", tunnel.NewInProcessConn(peerYRaw, true))
	go peerSession.Run()
	links := newPeerEdgeRegistry()
	links.set("region-x", peerSession)
	direct := &recordingDirectDialer{}
	return edgeplane.ConnectorEgressDialer{
		ResolveConnector: connectorDestinationResolver(meshRegistryWithConnectorInRegion(t, "region-a")),
		Tunnels:          tunnel.NewManager(),
		TenantID:         "tenant-a",
		LocalRegion:      "region-y",
		PeerEdges:        links,
		MeshEligible:     func(string) bool { return true },
		Direct:           direct,
	}, direct
}

var relayedRoute = edgeplane.NetworkExtensionRuntimeCopyTCPRoute{Host: "host.corp.internal", Port: 5432, SNI: "host.corp.internal", TenantID: "tenant-a"}

// The connector moved to region-x and the record still says region-a. The Edge of region-x holds its tunnel,
// carries the flow, and says a connector carried it; the bytes go through that connector.
func TestAnEdgeAskedCarriesTheFlowThroughTheConnectorItHolds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	xTunnels := tunnel.NewManager()
	echoEdgeRaw, echoConnectorRaw := net.Pipe()
	defer echoEdgeRaw.Close()
	defer echoConnectorRaw.Close()
	xSession, _ := xTunnels.Register("conn-x", "tun-x", tunnel.NewInProcessConn(echoEdgeRaw, true))
	go xSession.Run()
	startFakeConnectorEcho(tunnel.NewInProcessConn(echoConnectorRaw, false))
	x := edgeplane.ConnectorEgressDialer{ResolveConnector: connectorDestinationResolver(meshRegistryWithConnectorInRegion(t, "region-a")),
		Tunnels: xTunnels, TenantID: "tenant-a", LocalRegion: "region-x", Direct: &recordingDirectDialer{}, ConnectorOnly: true}

	y, yDirect := edgeYAsking(t, ctx, x)
	conn, err := y.OpenTCPConnection(ctx, relayedRoute)
	if err != nil {
		t.Fatalf("the flow was refused although the Edge of region-x holds the connector: %v", err)
	}
	defer conn.Close()
	if yDirect.called {
		t.Fatal("the flow was dialled directly")
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if err := readFull(conn, got, 2*time.Second); err != nil || string(got) != "HELLO" {
		t.Fatalf("read %q (%v) through the connector the Edge of region-x holds", got, err)
	}
}

// Found in review. The Edge of region-x holds no connector for the destination and can reach it some other
// way. Whether it refuses (this release) or dials it directly and answers with an open connection (a release
// that does not know the question), the Edge that asked does not take it for a connector.
func TestAnEdgeThatReachesTheDestinationSomeOtherWayIsNotAConnector(t *testing.T) {
	for name, connectorOnly := range map[string]bool{"this release refuses": true, "a release that dials directly": false} {
		ctx, cancel := context.WithCancel(context.Background())
		reachable, far := net.Pipe()
		xDirect := &recordingDirectDialer{conn: reachable}
		x := edgeplane.ConnectorEgressDialer{ResolveConnector: connectorDestinationResolver(connector.NewRegistry()),
			Tunnels: tunnel.NewManager(), TenantID: "tenant-a", LocalRegion: "region-x", Direct: xDirect, ConnectorOnly: connectorOnly}
		y, yDirect := edgeYAsking(t, ctx, x)

		conn, err := y.OpenTCPConnection(ctx, relayedRoute)
		if err == nil || conn != nil {
			t.Errorf("%s: the flow was carried by an Edge that holds no connector for it", name)
		}
		if yDirect.called {
			t.Errorf("%s: the Edge that asked dialled the destination directly", name)
		}
		if xDirect.called == connectorOnly {
			t.Errorf("%s: the Edge that was asked dialled directly = %v", name, xDirect.called)
		}
		cancel()
		far.Close()
		reachable.Close()
	}
}
