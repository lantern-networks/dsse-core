package main

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tunnel"
)

// namedConnector plays a Connector that answers whatever it is sent with its own name, and counts what it was asked
// to open.
func namedConnector(transport tunnel.FrameTransport, name string, opened *atomic.Int32) {
	go func() {
		for {
			var frame tunnel.Frame
			if err := transport.ReadJSON(&frame); err != nil {
				return
			}
			switch frame.Type {
			case tunnel.FrameTCPOpen:
				opened.Add(1)
				_ = transport.WriteJSON(tunnel.Frame{Type: tunnel.FrameTCPOpenResult, RequestID: frame.RequestID, ApplicationID: frame.ApplicationID})
			case tunnel.FrameTCPData:
				if down, err := tunnel.NewTCPDataFrame(frame.RequestID, tunnel.TCPDirectionDown, []byte(name)); err == nil {
					_ = transport.WriteJSON(down)
				}
			}
		}
	}()
}

// The Edge a flow is relayed to carries it through a Connector of the Site it was decided for, or not at all. Site A
// has a network inside a wider one of Site B; both Edges read the same routes. While Site A's Connector is away, the
// Edge that holds only Site B's tunnel refuses, and Site B's network is not sent what was decided for Site A's.
func TestAFlowRelayedToAnotherEdgeIsCarriedByItsSiteThere(t *testing.T) {
	const tenant, destination = "tenant-a", "10.20.30.40"
	registry := connector.NewRegistry()
	for id, of := range map[string][2]string{"conn-a": {"site-a", "10.20.30.0/24"}, "conn-b": {"site-b", "10.20.0.0/16"}} {
		if _, err := registry.Register(model.ConnectorRegistration{ID: id, TenantID: tenant, Status: "active", PrivateBaseURL: "https://internal.invalid",
			EdgeRegionID: "region-x", ConnectorGroupID: of[0], ReachableRoutes: model.ConnectorReachableRoutes{CIDRs: []string{of[1]}}}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	resolve, candidates := connectorDestinationResolver(registry), connectorDestinationCandidates(registry)
	everywhere := func(string) bool { return true }
	for _, holdsA := range []bool{false, true} {
		for _, way := range []string{"connection", "dial"} {
			ctx, cancel := context.WithCancel(context.Background())
			// The Edge of region-x, where the Connectors attach.
			held := tunnel.NewManager()
			var openedA, openedB atomic.Int32
			attach := func(id, name string, opened *atomic.Int32) {
				edgeRaw, connectorRaw := net.Pipe()
				t.Cleanup(func() { _ = edgeRaw.Close(); _ = connectorRaw.Close() })
				session, _ := held.Register(id, "tun-"+id, tunnel.NewInProcessConn(edgeRaw, true))
				go session.Run()
				namedConnector(tunnel.NewInProcessConn(connectorRaw, false), name, opened)
			}
			attach("conn-b", "B", &openedB)
			if holdsA {
				attach("conn-a", "A", &openedA)
			}
			asked := edgeplane.ConnectorEgressDialer{ResolveConnector: resolve, ListConnectors: candidates, Tunnels: held, TenantID: tenant,
				LocalRegion: "region-x", Direct: &recordingDirectDialer{}, ConnectorOnly: true}
			linkX, linkY := net.Pipe()
			t.Cleanup(func() { _ = linkX.Close(); _ = linkY.Close() })
			go func() { _ = serveMeshIngressTunnel(ctx, tunnel.NewInProcessConn(linkX, false), asked, tenant, nil) }()
			// The Edge of region-y, where the device is: it holds no tunnel, and a link to region-x.
			links := tunnel.NewManager()
			link, _ := links.Register("peer_region-x", "tun-peer", tunnel.NewInProcessConn(linkY, true))
			go link.Run()
			peers := newPeerEdgeRegistry()
			peers.set("region-x", link)
			carried := edgeplane.Carried{By: edgeplane.CarryByConnector, Site: "site-a"}
			var conn io.ReadWriteCloser
			var err error
			if way == "connection" {
				conn, err = edgeplane.ConnectorEgressDialer{ResolveConnector: resolve, ListConnectors: candidates, Tunnels: tunnel.NewManager(), TenantID: tenant,
					LocalRegion: "region-y", PeerEdges: peers, MeshEligible: everywhere, Direct: &recordingDirectDialer{}}.
					OpenTCPConnection(ctx, edgeplane.NetworkExtensionRuntimeCopyTCPRoute{Host: destination, Port: 5432, TenantID: tenant, Carriage: carried})
			} else {
				var dialled net.Conn
				dialled, err = edgeplane.ConnectorEgressDialContextWithCandidates(nil, resolve, candidates, tunnel.NewManager(), tenant, "region-y", nil, peers, everywhere)(
					edgeplane.WithCarriage(ctx, carried), "tcp", destination+":5432")
				if dialled != nil {
					conn = dialled
				}
			}
			answered := ""
			if err == nil && conn != nil {
				_, _ = conn.Write([]byte("?"))
				got := make([]byte, 1)
				if rerr := readFull(conn, got, 2*time.Second); rerr == nil {
					answered = string(got)
				}
				_ = conn.Close()
			}
			want := map[bool]string{true: "A", false: ""}[holdsA]
			if answered != want || openedB.Load() != 0 || (err == nil) != holdsA {
				t.Errorf("%s, site-a's Connector attached=%v: answered by %q (%v), want %q; site-b was asked to open %d", way, holdsA, answered, err, want, openedB.Load())
			}
			cancel()
		}
	}
}

// An Edge that does not say which Site's Connector carried a flow, as one of an earlier release does not, has not
// said that the Site the flow was decided for did. A flow decided for no Site is kept as before.
func TestAnAnswerThatNamesNoSiteIsNotTakenForTheSite(t *testing.T) {
	const tenant = "tenant-a"
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-a", TenantID: tenant, Status: "active", PrivateBaseURL: "https://internal.invalid",
		EdgeRegionID: "region-x", ConnectorGroupID: "site-a", ReachableRoutes: model.ConnectorReachableRoutes{CIDRs: []string{"10.20.30.0/24"}}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, decidedForASite := range []bool{true, false} {
		linkX, linkY := net.Pipe()
		t.Cleanup(func() { _ = linkX.Close(); _ = linkY.Close() })
		startFakeConnectorEcho(tunnel.NewInProcessConn(linkX, false)) // answers "a connector carried it", and names no Site
		links := tunnel.NewManager()
		link, _ := links.Register("peer_region-x", "tun-peer", tunnel.NewInProcessConn(linkY, true))
		go link.Run()
		peers := newPeerEdgeRegistry()
		peers.set("region-x", link)
		route := edgeplane.NetworkExtensionRuntimeCopyTCPRoute{Host: "10.20.30.40", Port: 5432, TenantID: tenant}
		if decidedForASite {
			route.Carriage = edgeplane.Carried{By: edgeplane.CarryByConnector, Site: "site-a"}
		}
		conn, err := edgeplane.ConnectorEgressDialer{ResolveConnector: connectorDestinationResolver(registry), Tunnels: tunnel.NewManager(), TenantID: tenant,
			LocalRegion: "region-y", PeerEdges: peers, MeshEligible: func(string) bool { return true }, Direct: &recordingDirectDialer{}}.
			OpenTCPConnection(context.Background(), route)
		if (err == nil) == decidedForASite {
			t.Errorf("decided for a Site=%v: %v", decidedForASite, err)
		}
		if conn != nil {
			_ = conn.Close()
		}
	}
}
