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

// An app published as an address range (a network route such as 10.20.0.0/16) was tested with the range as the
// host to probe: the connector refused it or looked it up as a name, so the test always failed while the route
// might carry traffic. A range has no single host to test. The server refuses the test with a stable code and
// never asks the connector; a single address published as a network route, a TCP app and a web app are tested as
// before.
func TestARangeRouteIsRefusedTheTestAndTheConnectorIsNotAsked(t *testing.T) {
	const (
		rangeApp  = "app_office_lan"
		range6App = "app_office_lan6"
		hostApp   = "app_printer"
		tcpApp    = "app_postgres"
		webApp    = "app_wiki"
	)
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{
		ID: "conn_range_001", TenantID: reachabilityTestTenant, ConnectorGroupID: "cgrp_lab_001", Name: "Tokyo DC",
		EdgeRegionID: "local", EdgeClusterID: "local-edge-001", ApplicationIDs: []string{rangeApp, range6App, hostApp, tcpApp, webApp},
		PrivateBaseURL: "http://connector.local", Status: "registered", Metadata: map[string]any{},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	tunnelManager := tunnel.NewManagerWithRequestTimeout(2 * time.Second)
	session, _ := tunnelManager.Register("conn_range_001", "tun_range_001", tunnel.NewInProcessConn(clientRaw, true))
	serverTunnelConn := tunnel.NewInProcessConn(serverRaw, false)
	go func() { _ = session.Run() }()

	// The connector's side: every destination it is asked about answers reachable, and each host asked is kept.
	var mu sync.Mutex
	var asked []string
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
			asked = append(asked, f.Host)
			mu.Unlock()
			result := &tunnel.ProbeResult{Host: f.Host, Port: f.Port, Protocol: f.ProbeProtocol, Reachable: true,
				DNS: tunnel.ProbeLayerResult{Attempted: true, OK: true}, TCP: tunnel.ProbeLayerResult{Attempted: true, OK: true}}
			if f.ProbeProtocol == tunnel.ProbeProtocolWeb {
				result.TLS = tunnel.ProbeLayerResult{Attempted: true, OK: true}
				result.HTTP = tunnel.ProbeLayerResult{Attempted: true, OK: true}
				result.HTTPStatus = 200
			}
			_ = serverTunnelConn.WriteJSON(tunnel.Frame{Type: tunnel.FrameProbeResult, RequestID: f.RequestID, TunnelID: f.TunnelID, Probe: result})
		}
	}()

	handler := newServerWithConfig(serverConfig{
		Evaluator: testEvaluatorWithPolicies(nil), Writer: writer, Registry: registry, TunnelManager: tunnelManager,
	})
	publish := func(app string, body map[string]any) {
		t.Helper()
		body["connector_group_id"] = "cgrp_lab_001"
		raw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/applications/"+app+"/publish", bytes.NewReader(raw)))
		if rec.Code != http.StatusOK {
			t.Fatalf("publish %s = %d %s", app, rec.Code, rec.Body.String())
		}
	}
	publish(rangeApp, map[string]any{"name": "Office LAN", "destination": "10.20.0.0/16", "publish_protocol": "network"})
	publish(range6App, map[string]any{"name": "Office LAN v6", "destination": "fd00:20::/64", "publish_protocol": "network"})
	publish(hostApp, map[string]any{"name": "Printer", "destination": "10.30.0.5", "destination_port": 9100, "publish_protocol": "network"})
	publish(tcpApp, map[string]any{"name": "Postgres", "destination": "pg.internal.example.com", "destination_port": 5432, "publish_protocol": "tcp"})
	publish(webApp, map[string]any{"name": "Wiki", "destination": "wiki.internal.example.com", "destination_port": 8443, "publish_protocol": "web"})

	test := func(app string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/applications/"+app+"/reachability", bytes.NewReader([]byte("{}"))))
		return rec
	}

	// 0.5.3: an application this Edge has no route for was tested against a placeholder host.
	if rec := test("app_not_here_yet"); rec.Code != http.StatusConflict || !bytes.Contains(rec.Body.Bytes(), []byte(reachabilityNotOnThisEdgeCode)) {
		t.Fatalf("an app without a route here = %d %s", rec.Code, rec.Body.String())
	}

	for _, app := range []string{rangeApp, range6App} {
		rec := test(app)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s reachability = %d %s, want 400: a range has no single host to test", app, rec.Code, rec.Body.String())
		}
		var refusal map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &refusal); err != nil {
			t.Fatal(err)
		}
		if refusal["code"] != reachabilityRangeNotTestableCode || refusal["error"] == "" {
			t.Fatalf("%s refusal = %v, want code %q and an error sentence", app, refusal, reachabilityRangeNotTestableCode)
		}
	}
	mu.Lock()
	askedForRange := append([]string(nil), asked...)
	mu.Unlock()
	if len(askedForRange) != 0 {
		t.Fatalf("the connector was asked to probe %v for a range route; nothing should be sent", askedForRange)
	}

	// A single address published as a network route is reached by a TCP connection, so it is tested by one.
	for _, want := range []struct{ app, host, probe string }{
		{hostApp, "10.30.0.5", tunnel.ProbeProtocolTCP},
		{tcpApp, "pg.internal.example.com", tunnel.ProbeProtocolTCP},
		{webApp, "wiki.internal.example.com", tunnel.ProbeProtocolWeb},
	} {
		rec := test(want.app)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s reachability = %d %s, want it tested as before", want.app, rec.Code, rec.Body.String())
		}
		var result reachabilityResult
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.Status != reachabilityStatusOK || !result.Reachable || result.Destination.Host != want.host || result.Destination.ProbeProtocol != want.probe {
			t.Fatalf("%s result = %+v, want reachable at %s by %s", want.app, result, want.host, want.probe)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 3 {
		t.Fatalf("the connector was asked about %v, want the three single-host apps only", asked)
	}
}
