package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/dlp"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/inspection"
	"github.com/lantern-networks/dsse-core/model"
	swg "github.com/lantern-networks/dsse-core/swg"
)

const webSocketTestCard = "4111111111111111"

// clientFrame builds a masked client frame.
func clientFrame(fin bool, opcode byte, payload string) []byte {
	first := opcode
	if fin {
		first |= 0x80
	}
	frame := []byte{first}
	switch n := len(payload); {
	case n < 126:
		frame = append(frame, 0x80|byte(n))
	case n < 1<<16:
		frame = binary.BigEndian.AppendUint16(append(frame, 0x80|126), uint16(n))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, 0x80|127), uint64(n))
	}
	mask := [4]byte{0x11, 0xa2, 0x33, 0xc4}
	body := []byte(payload)
	maskWebSocketPayload(body, mask, 0)
	return append(append(frame, mask[:]...), body...)
}

type webSocketBytes struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *webSocketBytes) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *webSocketBytes) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.b.Bytes())
}

// webSocketDLPTunnel runs the Edge's real tunnel over an inspected WebSocket.
type webSocketDLPTunnel struct {
	client   *io.PipeWriter
	toClient *webSocketBytes
	origin   net.Conn
	atOrigin *webSocketBytes
	done     chan error
	events   *inspection.Store
}

func startWebSocketDLPTunnel(t *testing.T, config edgeSWGHTTPEgressHandlerConfig, events *inspection.Store, dec model.AccessDecision) *webSocketDLPTunnel {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://ai.example.com/chat", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits")
	hook := installEdgeSWGHTTPEgressDLP(req, config, dec)
	if !hook.websocket || req.Header.Get("Sec-WebSocket-Extensions") != "" {
		t.Fatalf("the handshake was not prepared for inspection: websocket=%t extensions=%q", hook.websocket, req.Header.Get("Sec-WebSocket-Extensions"))
	}
	edgeSide, origin := net.Pipe()
	resp := &http.Response{StatusCode: http.StatusSwitchingProtocols, Header: http.Header{}, Body: edgeSide}
	if !hook.inspectWebSocket(context.Background(), resp) {
		t.Fatal("a plain WebSocket was refused")
	}
	clientBody, client := io.Pipe()
	tun := &webSocketDLPTunnel{client: client, toClient: &webSocketBytes{}, origin: origin, atOrigin: &webSocketBytes{}, done: make(chan error, 1), events: events}
	go func() { _, _ = io.Copy(tun.atOrigin, origin) }()
	go func() {
		tun.done <- edgeplane.CopyNetworkExtensionLabTLSWebSocketTunnel(context.Background(), "ai.example.com", 1, clientBody, tun.toClient, resp.Body.(io.ReadWriteCloser))
	}()
	t.Cleanup(func() { _ = client.Close(); _ = origin.Close(); _ = clientBody.Close() })
	return tun
}

func (tun *webSocketDLPTunnel) send(t *testing.T, frames ...[]byte) {
	t.Helper()
	sent := make(chan error, 1)
	go func() { _, err := tun.client.Write(bytes.Join(frames, nil)); sent <- err }()
	select {
	case err := <-sent:
		if err != nil {
			t.Fatalf("send: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel stopped reading the client")
	}
}

func waitForWebSocket(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (tun *webSocketDLPTunnel) wantStopped(t *testing.T, code uint16) {
	t.Helper()
	select {
	case err := <-tun.done:
		if err != nil {
			t.Fatalf("tunnel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stayed open after a stopped message")
	}
	got := tun.toClient.Bytes()
	if len(got) < 4 || got[0] != 0x88 || int(got[1]) != len(got)-2 || binary.BigEndian.Uint16(got[2:]) != code {
		t.Fatalf("the client was told % x, want one close frame with code %d", got, code)
	}
}

func (tun *webSocketDLPTunnel) matches() (out []model.InspectionEvent) {
	for _, ev := range tun.events.ListByTenant("tenant-a") {
		if ev.FindingType != nil && *ev.FindingType == "dlp_match" {
			out = append(out, ev)
		}
	}
	return out
}

func TestWebSocketDLPObserveRelaysEveryFrameUnchangedAndRecordsPerMessage(t *testing.T) {
	config, events := newDLPTestConfig(t)
	tun := startWebSocketDLPTunnel(t, config, events, dlpDecWithInspect("d", "tenant-a", "app", "observe", "credit_card"))
	long := strings.Repeat("plain words ", 9000) // above 64 KiB: the 8-byte length
	frames := [][]byte{
		clientFrame(true, 1, `{"text":"hello"}`),
		clientFrame(true, 1, `{"text":"card `+webSocketTestCard+`"}`),
		clientFrame(false, 1, `{"text":"card 41111111`), // one value over two fragments, a ping in between
		clientFrame(true, 9, "ping"),
		clientFrame(true, 0, `11111111"}`),
		clientFrame(true, 1, long),
		clientFrame(true, 1, ""),
		clientFrame(false, 1, "a"),
		clientFrame(true, 0, ""),
		clientFrame(true, 2, "\x00\x01\x02 binary "+webSocketTestCard),
		clientFrame(true, 2, `{"declared":"binary","card":"`+webSocketTestCard+`"}`),
		clientFrame(true, 8, "\x03\xe8"),
	}
	tun.send(t, frames...)
	want := bytes.Join(frames, nil)
	waitForWebSocket(t, "every frame", func() bool { return len(tun.atOrigin.Bytes()) >= len(want) })
	if !bytes.Equal(tun.atOrigin.Bytes(), want) {
		t.Fatal("the destination received other bytes than the client sent")
	}
	waitForWebSocket(t, "three findings", func() bool { return len(tun.matches()) == 3 })
	for _, ev := range tun.matches() {
		if ev.Metadata["dlp_action"] != "observe" || ev.Metadata["request_content_type"] != websocketDLPContentType {
			t.Fatalf("unexpected finding: %+v", ev.Metadata)
		}
	}
	if _, err := tun.origin.Write([]byte{0x81, 2, 'o', 'k'}); err != nil {
		t.Fatal(err)
	}
	waitForWebSocket(t, "the answer", func() bool { return bytes.Equal(tun.toClient.Bytes(), []byte{0x81, 2, 'o', 'k'}) })
}

func TestWebSocketDLPBlockStopsTheMessageBeforeItLeaves(t *testing.T) {
	for _, tc := range []struct {
		name, action string
		frames       [][]byte
	}{
		{"one frame", "block", [][]byte{clientFrame(true, 1, `{"text":"card `+webSocketTestCard+`"}`)}},
		{"stop with 401", "authenticate", [][]byte{clientFrame(true, 1, webSocketTestCard)}},
		{"over two fragments", "block", [][]byte{clientFrame(false, 1, "41111111"), clientFrame(true, 10, ""), clientFrame(true, 0, "11111111")}},
		{"text declared binary", "block", [][]byte{clientFrame(true, 2, "card "+webSocketTestCard)}},
		{"at the end of a long message", "block", [][]byte{clientFrame(true, 1, strings.Repeat("plain words ", 9000)+webSocketTestCard)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, events := newDLPTestConfig(t)
			tun := startWebSocketDLPTunnel(t, config, events, dlpDecWithInspect("d", "tenant-a", "app", tc.action, "credit_card"))
			ordinary := clientFrame(true, 1, `{"text":"an ordinary question"}`)
			tun.send(t, append([][]byte{ordinary}, tc.frames...)...)
			tun.wantStopped(t, websocketClosePolicyViolation)
			got := tun.atOrigin.Bytes()
			if !bytes.HasPrefix(got, ordinary) {
				t.Fatal("an ordinary message did not reach the destination")
			}
			// What left of the stopped message, read as the destination would: never a whole message, never the value.
			rest := bytes.NewReader(got[len(ordinary):])
			if rest.Len() > 0 {
				h, err := readClientWebSocketHeader(bufio.NewReader(rest))
				if err != nil {
					t.Fatalf("the destination received broken framing: %v", err)
				}
				payload, _ := io.ReadAll(newWebSocketMessage(bufio.NewReader(bytes.NewReader(got[len(ordinary)+len(h.raw):])), io.Discard, h))
				if int64(len(payload)) == h.length && h.fin || strings.Contains(string(payload), "4111") {
					t.Fatalf("the stopped message reached the destination (%d bytes)", len(payload))
				}
			}
			found := tun.matches()
			if len(found) != 1 || found[0].Metadata["dlp_action"] != tc.action || found[0].Metadata["dlp_destination"] == "" {
				t.Fatalf("the stop was not recorded once: %+v", found)
			}
		})
	}
}

// A close frame may only be put between two frames of the destination.
func TestWebSocketDLPStopDuringAnAnswerDoesNotCorruptIt(t *testing.T) {
	config, events := newDLPTestConfig(t)
	tun := startWebSocketDLPTunnel(t, config, events, dlpDecWithInspect("d", "tenant-a", "app", "block", "credit_card"))
	partial := []byte{0x81, 100, 'h', 'a', 'l', 'f'}
	if _, err := tun.origin.Write(partial); err != nil {
		t.Fatal(err)
	}
	waitForWebSocket(t, "the partial answer", func() bool { return len(tun.toClient.Bytes()) == len(partial) })
	tun.send(t, clientFrame(true, 1, webSocketTestCard))
	select {
	case <-tun.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stayed open")
	}
	if !bytes.Equal(tun.toClient.Bytes(), partial) {
		t.Fatalf("bytes were put inside the destination's frame: % x", tun.toClient.Bytes())
	}
}

func TestWebSocketDLPRefusesBytesItCannotRead(t *testing.T) {
	unmasked := []byte{0x81, 5, 'h', 'e', 'l', 'l', 'o'}
	compressed := clientFrame(true, 1, "x")
	compressed[0] |= 0x40
	for name, frame := range map[string][]byte{
		"unmasked": unmasked, "extension bit": compressed, "unknown opcode": clientFrame(true, 3, "x"),
		"continuation of nothing": clientFrame(true, 0, "x"), "fragmented ping": clientFrame(false, 9, "x"),
		"a new message inside a message": append(clientFrame(false, 1, "a"), clientFrame(true, 1, "b")...),
	} {
		t.Run(name, func(t *testing.T) {
			config, events := newDLPTestConfig(t)
			tun := startWebSocketDLPTunnel(t, config, events, dlpDecWithInspect("d", "tenant-a", "app", "observe", "credit_card"))
			tun.send(t, frame)
			tun.wantStopped(t, websocketCloseProtocolError)
		})
	}
}

// One connection can stay open for days: an edit of its policy applies to the next message.
func TestWebSocketDLPAppliesAnEditedPolicyToAnOpenConnection(t *testing.T) {
	config, events := newDLPTestConfig(t)
	store := newDLPPolicyObjectStore()
	policy := policyLibraryFixture("tenant-a", "p")
	policy.OnMatch = "observe"
	if err := store.Upsert(policy); err != nil {
		t.Fatal(err)
	}
	config.DLPPolicies = store
	dec := dlpDecWithInspect("d", "tenant-a", "app", "observe")
	dec.Actions[0].Metadata["dlp_policy_id"] = "p"
	tun := startWebSocketDLPTunnel(t, config, events, dec)
	first := clientFrame(true, 1, "first "+webSocketTestCard)
	tun.send(t, first)
	waitForWebSocket(t, "the observed message", func() bool { return bytes.Equal(tun.atOrigin.Bytes(), first) && len(tun.matches()) == 1 })
	policy.OnMatch = "block"
	if err := store.Upsert(policy); err != nil {
		t.Fatal(err)
	}
	tun.send(t, clientFrame(true, 1, "second "+webSocketTestCard))
	tun.wantStopped(t, websocketClosePolicyViolation)
	if !bytes.Equal(tun.atOrigin.Bytes(), first) {
		t.Fatal("the second message reached the destination")
	}
}

func TestWebSocketDLPReleasesItsReservationBetweenMessages(t *testing.T) {
	config, events := newDLPTestConfig(t)
	before := dlp.DefaultRetentionBudget().Status()
	tun := startWebSocketDLPTunnel(t, config, events, dlpDecWithInspect("d", "tenant-a", "app", "block", "credit_card"))
	frame := clientFrame(true, 1, "an ordinary message")
	for range 50 {
		tun.send(t, frame)
	}
	waitForWebSocket(t, "the messages", func() bool { return len(tun.atOrigin.Bytes()) == 50*len(frame) })
	released := func() bool { return dlp.DefaultRetentionBudget().Status() == before }
	waitForWebSocket(t, "the reservation to be released", released)
	// The destination goes away in the middle of a message too long to be read whole.
	long := clientFrame(true, 1, strings.Repeat("plain words ", dlpWholeBodyBytes/10))
	part := dlpWholeBodyBytes + 200000
	tun.send(t, long[:part])
	waitForWebSocket(t, "the start of the long message", func() bool { return len(tun.atOrigin.Bytes()) > 50*len(frame) })
	_ = tun.origin.Close()
	go func() { _, _ = tun.client.Write(long[part:]) }()
	select {
	case <-tun.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel outlived its destination")
	}
	waitForWebSocket(t, "the reservation of an abandoned message to be released", released)
}

// webSocketTestTunnelWriter gives the egress handler a client to tunnel to.
type webSocketTestTunnelWriter struct {
	*httptest.ResponseRecorder
	client   io.Reader
	toClient io.Writer
}

func (w *webSocketTestTunnelWriter) TunnelSWGHTTPEgressWebSocket(resp *http.Response) error {
	return edgeplane.CopyNetworkExtensionLabTLSWebSocketTunnel(context.Background(), "", 1, w.client, w.toClient, resp.Body.(io.ReadWriteCloser))
}

type webSocketDLPUpstream struct {
	extensions string // what the destination claims to have negotiated
	offered    string
	calls      int
	received   *webSocketBytes
}

func (u *webSocketDLPUpstream) RoundTrip(req *http.Request) (*http.Response, error) {
	u.calls++
	u.offered = req.Header.Get("Sec-WebSocket-Extensions")
	edgeSide, origin := net.Pipe()
	go func() { _, _ = io.Copy(u.received, origin); _ = origin.Close() }()
	header := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}
	if u.extensions != "" {
		header.Set("Sec-WebSocket-Extensions", u.extensions)
	}
	return &http.Response{StatusCode: http.StatusSwitchingProtocols, Header: header, Body: edgeSide, Request: req}, nil
}

// Through the egress handler: the rule of the destination decides whether the messages are inspected.
func TestWebSocketDLPThroughTheEgressHandler(t *testing.T) {
	const offer = "permessage-deflate"
	run := func(t *testing.T, rule *model.DLPRule, policyID string, upstream *webSocketDLPUpstream) (*httptest.ResponseRecorder, []byte, []model.InspectionEvent) {
		bundle, policies := testNetworkExtensionLabTLSSWGPolicyBundle()
		if rule != nil {
			rule.TenantID, rule.Status = bundle.TenantID, "active"
			bundle.DLPRules = []model.DLPRule{*rule}
		}
		if policyID != "" {
			policies = append([]model.Policy(nil), policies...)
			for i := range policies {
				policies[i].DLP = &model.DLPSpec{PolicyID: policyID}
			}
		}
		path := t.TempDir() + "/operator_config.json"
		if err := os.WriteFile(path, []byte(`{"schema_version":"swg_tenant_restriction_operator_config.v1","status":"active","tenant_id":"tenant_swg_lab","header_values":[{"ref":"operator_config_ref:google_workspace_allowed_domains","tenant_id":"tenant_swg_lab","saas_application_id":"saas_google_workspace","provider":"google_workspace","header_name":"X-GoogApps-Allowed-Domains","header_value_kind":"configured_allowed_domains","value":"allowed.example","status":"active","metadata":{"operator_managed":true,"operator_config_value_secret":false,"captured_secret_material_committed":false,"report_value_material_logged":false}}],"metadata":{"designated_operator_config_file":true}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		runtime, err := swg.LoadRuntimeConfig(swg.RuntimeConfigInput{TenantRestrictionOperatorConfigPath: path, PolicyBundle: bundle, RuntimeTLSDecryptionObserved: true, MacCATrustObserved: true})
		if err != nil {
			t.Fatal(err)
		}
		config, events := newDLPTestConfig(t)
		config.Evaluator = decision.Evaluator{Policies: policies, PolicyBundle: bundle, EdgeRegionID: "local", EdgeClusterID: "local-edge-001"}
		config.Registry = connector.NewRegistry()
		config.ProxyClient = &http.Client{Transport: upstream}
		config.SWGRuntime = runtime
		config.DLPPolicies = newDLPPolicyObjectStore()
		config.DecisionStore = newAccessDecisionStore()
		config.DeviceAuthenticatedInProcess = true
		req := httptest.NewRequest(http.MethodGet, edgeplane.EdgeSWGHTTPEgressPath, nil)
		req.Header.Set(edgeplane.EdgeSWGHTTPEgressTargetURLHeader, "https://accounts.google.com/chat")
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Extensions", offer)
		toClient := &webSocketBytes{}
		clientBody, client := io.Pipe()
		go func() {
			_, _ = client.Write(clientFrame(true, 1, "card "+webSocketTestCard))
			time.Sleep(200 * time.Millisecond)
			_ = client.CloseWithError(io.ErrUnexpectedEOF) // the client goes away
		}()
		rec := httptest.NewRecorder()
		newEdgeSWGHTTPEgressHandler(config).ServeHTTP(&webSocketTestTunnelWriter{ResponseRecorder: rec, client: clientBody, toClient: toClient}, req)
		return rec, toClient.Bytes(), events.ListByTenant(bundle.TenantID)
	}
	block := func() *model.DLPRule {
		return &model.DLPRule{ID: "r", Identifiers: []string{"credit_card"}, OnMatch: "block"}
	}

	t.Run("a rule that blocks", func(t *testing.T) {
		up := &webSocketDLPUpstream{received: &webSocketBytes{}}
		_, toClient, events := run(t, block(), "", up)
		if up.offered != "" || len(up.received.Bytes()) != 0 || len(toClient) < 4 || toClient[0] != 0x88 {
			t.Fatalf("offered %q, %d bytes at the destination, client told % x", up.offered, len(up.received.Bytes()), toClient)
		}
		if ev := dlpEventByFindingType(events, "dlp_match"); ev == nil || ev.Metadata["dlp_destination"] != "accounts.google.com" {
			t.Fatalf("no finding with its destination: %+v", events)
		}
	})
	t.Run("no DLP rule", func(t *testing.T) {
		up := &webSocketDLPUpstream{received: &webSocketBytes{}, extensions: offer}
		run(t, nil, "", up)
		if up.offered != offer || !bytes.Equal(up.received.Bytes(), clientFrame(true, 1, "card "+webSocketTestCard)) {
			t.Fatalf("a WebSocket no DLP policy applies to was changed: offered %q, %d bytes", up.offered, len(up.received.Bytes()))
		}
	})
	t.Run("an extension nobody offered", func(t *testing.T) {
		up := &webSocketDLPUpstream{received: &webSocketBytes{}, extensions: offer}
		rec, _, _ := run(t, block(), "", up)
		if rec.Code != http.StatusBadGateway || len(up.received.Bytes()) != 0 {
			t.Fatalf("status %d, %d bytes at the destination", rec.Code, len(up.received.Bytes()))
		}
	})
	t.Run("the assigned policy is missing", func(t *testing.T) {
		up := &webSocketDLPUpstream{received: &webSocketBytes{}}
		rec, _, events := run(t, nil, "removed", up)
		if rec.Code != http.StatusForbidden || up.calls != 0 || dlpEventByFindingType(events, "dlp_policy_unavailable") == nil {
			t.Fatalf("status %d, %d upstream calls, events %+v", rec.Code, up.calls, events)
		}
	})
}
