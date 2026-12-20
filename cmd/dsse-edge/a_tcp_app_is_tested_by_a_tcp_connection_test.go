package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tunnel"
)

// An internal app added first and then published as a TCP app kept the service family it was given when added,
// "https", and its connection test tried TLS and HTTP on it: a database that answered every TCP connection read
// "failure layer: TLS". The test goes through the connector the app uses, as a TCP connection, and answers in the
// same shape; a web app is still tested by TLS and HTTP.
func TestATCPAppIsTestedByATCPConnectionThroughItsConnector(t *testing.T) {
	const (
		tcpApp = "app_postgres"
		webApp = "app_wiki"
	)
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{
		ID: "conn_tcp_001", TenantID: reachabilityTestTenant, ConnectorGroupID: "cgrp_lab_001", Name: "Tokyo DC",
		EdgeRegionID: "local", EdgeClusterID: "local-edge-001", ApplicationIDs: []string{tcpApp, webApp},
		PrivateBaseURL: "http://connector.local", Status: "registered", Metadata: map[string]any{},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	tunnelManager := tunnel.NewManagerWithRequestTimeout(2 * time.Second)
	session, _ := tunnelManager.Register("conn_tcp_001", "tun_tcp_001", tunnel.NewInProcessConn(clientRaw, true))
	serverTunnelConn := tunnel.NewInProcessConn(serverRaw, false)
	go func() { _ = session.Run() }()

	// The connector's side, answering as its probe does: the database speaks TCP and nothing else, so a TLS
	// handshake on it fails; the wiki speaks TLS and HTTP.
	var mu sync.Mutex
	asked := map[string]string{}
	go func() {
		for {
			var f tunnel.Frame
			if err := serverTunnelConn.ReadJSON(&f); err != nil {
				return
			}
			if f.Type != tunnel.FrameProbeRequest {
				continue
			}
			mu.Lock()
			asked[f.Host] = f.ProbeProtocol
			mu.Unlock()
			result := &tunnel.ProbeResult{Host: f.Host, Port: f.Port, Protocol: f.ProbeProtocol,
				DNS: tunnel.ProbeLayerResult{Attempted: true, OK: true}, TCP: tunnel.ProbeLayerResult{Attempted: true, OK: true},
				ResolvedIPs: []string{"10.10.4.12"}}
			switch {
			case f.ProbeProtocol == tunnel.ProbeProtocolTCP:
				result.Reachable = true
			case f.Host == "pg.internal.example.com":
				result.TLS = tunnel.ProbeLayerResult{Attempted: true, Error: "remote error: tls: handshake failure"}
				result.FailureLayer = tunnel.ProbeFailureLayerTLS
			default:
				result.TLS = tunnel.ProbeLayerResult{Attempted: true, OK: true}
				result.HTTP = tunnel.ProbeLayerResult{Attempted: true, OK: true}
				result.HTTPStatus = 200
				result.Reachable = true
			}
			_ = serverTunnelConn.WriteJSON(tunnel.Frame{Type: tunnel.FrameProbeResult, RequestID: f.RequestID, TunnelID: f.TunnelID, Probe: result})
		}
	}()

	handler := newServerWithConfig(serverConfig{
		Evaluator: testEvaluatorWithPolicies(nil), Writer: writer, Registry: registry, TunnelManager: tunnelManager,
	})
	post := func(path string, body any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)))
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s = %d %s", path, rec.Code, rec.Body.String())
		}
	}
	// Added on the Applications screen first (no type, so the web family), then published as a TCP app.
	post("/admin/applications", map[string]any{"application_id": tcpApp, "name": "Postgres", "application_type": "private_app", "status": "active"})
	post("/admin/applications/"+tcpApp+"/publish", map[string]any{"destination": "pg.internal.example.com", "destination_port": 5432, "publish_protocol": "tcp", "connector_group_id": "cgrp_lab_001"})
	post("/admin/applications/"+webApp+"/publish", map[string]any{"name": "Wiki", "destination": "wiki.internal.example.com", "destination_port": 8443, "publish_protocol": "web", "connector_group_id": "cgrp_lab_001"})

	test := func(app string) reachabilityResult {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/applications/"+app+"/reachability", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s reachability = %d %s", app, rec.Code, rec.Body.String())
		}
		var result reachabilityResult
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}

	db := test(tcpApp)
	mu.Lock()
	dbAsked := asked["pg.internal.example.com"]
	mu.Unlock()
	if dbAsked != tunnel.ProbeProtocolTCP {
		t.Fatalf("the connector was asked to probe the TCP app as %q, want a TCP connection", dbAsked)
	}
	if db.Status != reachabilityStatusOK || !db.Reachable || db.FailureLayer != "" || db.Destination.ProbeProtocol != tunnel.ProbeProtocolTCP {
		t.Fatalf("TCP app result = %+v, want reachable over TCP", db)
	}
	if db.Connector == nil || db.Connector.ConnectorID != "conn_tcp_001" {
		t.Fatalf("TCP app was not tested through its connector: %+v", db.Connector)
	}
	if db.Probe == nil || !db.Probe.TCP.OK || db.Probe.TLS.Attempted || db.Probe.HTTP.Attempted {
		t.Fatalf("TCP app layers = %+v, want TCP ok and no TLS/HTTP attempt", db.Probe)
	}

	wiki := test(webApp)
	mu.Lock()
	wikiAsked := asked["wiki.internal.example.com"]
	mu.Unlock()
	if wikiAsked != tunnel.ProbeProtocolWeb || wiki.Destination.ProbeProtocol != tunnel.ProbeProtocolWeb {
		t.Fatalf("the web app was probed as %q / %q, want TLS and HTTP as before", wikiAsked, wiki.Destination.ProbeProtocol)
	}
	if !wiki.Reachable || wiki.Probe == nil || !wiki.Probe.TLS.OK || !wiki.Probe.HTTP.OK || wiki.Probe.HTTPStatus != 200 {
		t.Fatalf("web app result = %+v probe=%+v", wiki, wiki.Probe)
	}
}
