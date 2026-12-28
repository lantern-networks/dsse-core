package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/dns"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/tunnel"
)

// carryingConnector plays a Connector at the far end of its tunnel: every connection it is asked to open is made to at.
func carryingConnector(t *testing.T, manager *tunnel.Manager, id, at string) {
	t.Helper()
	edgeRaw, connectorRaw := net.Pipe()
	t.Cleanup(func() { _ = edgeRaw.Close(); _ = connectorRaw.Close() })
	session, _ := manager.Register(id, "tun-"+id, tunnel.NewInProcessConn(edgeRaw, true))
	go session.Run()
	transport := tunnel.NewInProcessConn(connectorRaw, false)
	var writing sync.Mutex
	write := func(frame tunnel.Frame) {
		writing.Lock()
		defer writing.Unlock()
		_ = transport.WriteJSON(frame)
	}
	go func() {
		streams := map[string]net.Conn{}
		for {
			var frame tunnel.Frame
			if err := transport.ReadJSON(&frame); err != nil {
				return
			}
			switch frame.Type {
			case tunnel.FrameTCPOpen:
				upstream, err := net.Dial("tcp", at)
				if err != nil {
					write(tunnel.Frame{Type: tunnel.FrameTCPOpenResult, RequestID: frame.RequestID, Error: err.Error()})
					continue
				}
				t.Cleanup(func() { _ = upstream.Close() })
				streams[frame.RequestID] = upstream
				write(tunnel.Frame{Type: tunnel.FrameTCPOpenResult, RequestID: frame.RequestID, ApplicationID: frame.ApplicationID, CarriedBy: tunnel.CarriedByConnector})
				go func(id string) {
					buf := make([]byte, 16<<10)
					for {
						n, err := upstream.Read(buf)
						if n > 0 {
							if down, ferr := tunnel.NewTCPDataFrame(id, tunnel.TCPDirectionDown, buf[:n]); ferr == nil {
								write(down)
							}
						}
						if err != nil {
							return
						}
					}
				}(frame.RequestID)
			case tunnel.FrameTCPData:
				if payload, err := tunnel.TCPDataFramePayload(frame); err == nil && streams[frame.RequestID] != nil {
					_, _ = streams[frame.RequestID].Write(payload)
				}
			case tunnel.FrameTCPClose:
				if upstream := streams[frame.RequestID]; upstream != nil {
					_ = upstream.Close()
					delete(streams, frame.RequestID)
				}
			}
		}
	}()
}

// An administrator takes a network away from a Site, or gives it to another. The next request read out of a connection
// that was opened before goes where the route layer says now: to nothing, or to the other Site. The connection the
// Edge still holds to the first Site's application is not used for it, and a sign-in made for the first Site's
// application is not taken for one made for the second's.
func TestARequestIsCarriedByTheSiteThatHasItsRouteNow(t *testing.T) {
	const tenant, network = "tenant-route", "10.20.30.0/24"
	served := map[string]int{}
	var counting sync.Mutex
	application := func(site string) *httptest.Server {
		s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			counting.Lock()
			defer counting.Unlock()
			served[site]++
		}))
		t.Cleanup(s.Close)
		return s
	}
	a, b := application("a"), application("b")
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	registry := connector.NewRegistry()
	carries := func(id, site string, networks ...string) {
		t.Helper()
		if _, err := registry.Register(model.ConnectorRegistration{ID: id, TenantID: tenant, Status: "active", PrivateBaseURL: "https://internal.invalid",
			ConnectorGroupID: site, ReachableRoutes: model.ConnectorReachableRoutes{CIDRs: networks}}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	carries("conn-a", "site-a", network)
	carries("conn-b", "site-b")
	manager := tunnel.NewManager()
	carryingConnector(t, manager, "conn-a", a.Listener.Addr().String())
	carryingConnector(t, manager, "conn-b", b.Listener.Addr().String())

	rules := policy.NewStore(nil)
	rules.SetEastWestEnabled(tenant, true)
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	handler := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{Evaluator: decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: tenant}}, PolicyStore: rules,
		Writer: writer, DecisionStore: newAccessDecisionStore(), InspectionEvents: newInspectionEventStore(), Registry: registry, DeviceAuthenticatedInProcess: true,
		ProxyClient: edgeplane.ConnectorAwareProxyClient(&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}},
			connectorDestinationResolver(registry), manager, tenant, "", nil, nil, nil)})
	// Every request is read out of one connection, opened to an address of the network while site-a carried it.
	opened := edgeplane.NetworkExtensionRuntimeCopyTCPRoute{Host: "10.20.30.40", Port: 443, TenantID: tenant, ConnectorAccess: true,
		Carriage: edgeplane.Carried{By: edgeplane.CarryByConnector, Site: "site-a"}}
	asks := "https://example.com/"
	request := func(what string, status int, wantA, wantB int, says ...string) {
		t.Helper()
		req, err := edgeplane.BuildNetworkExtensionLabTLSForwardRequest(httptest.NewRequest(http.MethodGet, asks, nil), opened)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		counting.Lock()
		defer counting.Unlock()
		if rec.Code != status || served["a"] != wantA || served["b"] != wantB || len(says) > 0 && !strings.Contains(rec.Body.String(), says[0]) {
			t.Fatalf("%s: status %d, site-a served %d, site-b served %d; want %d, %d, %d (%.300s)", what, rec.Code, served["a"], served["b"], status, wantA, wantB, rec.Body.String())
		}
	}
	allow := func(mode string) {
		rules.SetCompiledEastWestRules(tenant, []decision.EastWestRule{{ID: "network", Priority: 1, Destinations: []string{network}, Mode: mode}})
	}
	allow(decision.EastWestModeAllow)
	request("site-a carries the network", http.StatusOK, 1, 0)
	request("and again, on the connection the Edge kept", http.StatusOK, 2, 0)

	carries("conn-a", "site-a")
	request("the network was taken away from site-a", http.StatusBadGateway, 2, 0, "no Connector carries this destination now")

	carries("conn-b", "site-b", network)
	request("the network was given to site-b", http.StatusOK, 2, 1)
	request("and again", http.StatusOK, 2, 2)

	// The connection was let through after the sign-in the rule asks for, when site-a carried the network.
	allow(decision.EastWestModeAuthenticate)
	opened.ConnectorSignInDoneForRule = "network"
	request("a sign-in made for site-a's application, asked of site-b's", http.StatusUnauthorized, 2, 2)

	carries("conn-b", "site-b")
	carries("conn-a", "site-a", network)
	request("site-a carries the network again", http.StatusOK, 3, 2)

	// And a sign-in made when this Edge reached the address itself is not one for what a Connector carries there now.
	opened.Carriage, asks = edgeplane.Carried{By: edgeplane.CarryDirectly}, "https://10.20.30.40/"
	request("a sign-in made before any Connector carried the network", http.StatusUnauthorized, 3, 2)
}

// A flow that is relayed without being decrypted is carried by the Site its destination was decided for.
func TestAConnectorAccessFlowIsCarriedByItsSite(t *testing.T) {
	application := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer application.Close()
	manager := tunnel.NewManager()
	carryingConnector(t, manager, "conn-a", application.Listener.Addr().String())
	m := openTestMux(t, dns.NewConntrackStore(), nil, func(c *serverConfig, rules *policy.Store) {
		registry := connector.NewRegistry()
		if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-a", TenantID: muxTestTenant, Status: "active", PrivateBaseURL: "https://internal.invalid",
			ConnectorGroupID: "site-a", ReachableRoutes: model.ConnectorReachableRoutes{CIDRs: []string{"10.20.30.0/24"}}}, time.Now()); err != nil {
			t.Fatal(err)
		}
		c.Registry, c.TunnelManager = registry, manager
		rules.SetEastWestEnabled(muxTestTenant, true)
	})
	m.rules.SetCompiledEastWestRules(muxTestTenant, []decision.EastWestRule{{ID: "network", Priority: 1, Destinations: []string{"10.20.30.0/24"}, Mode: decision.EastWestModeAllow}})
	id := m.open(t, "10.20.30.40:8080", []byte("GET / HTTP/1.1\r\nHost: 10.20.30.40\r\n\r\n"))
	for {
		kind, body := m.frame(t, id)
		if kind == 1 && bytes.Contains(body, []byte(" 200 ")) {
			return
		}
		if kind == 2 {
			t.Fatalf("closed before the application answered: %.200q", body)
		}
	}
}
