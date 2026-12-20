package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/idpregistry"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/revocation"
)

// A person marked High on People & Service Accounts is a person, not a session: the mark has to reach the
// traffic of the managed device that person is assigned to, which names them only through the IdP subject
// assigned to its OS account. Before, both steered paths looked the mark up by a user ID they never carried,
// and a rule written "deny when risk is at least High" let the marked person through from their own laptop.

// The policies an Internet Access rule "deny, apply only when risk is at least High" compiles to, and an
// allow for everything else.
func riskTestPolicies(port int) []model.Policy {
	return []model.Policy{
		{ID: "rule-egress-deny-when-high", TenantID: personTestTenant, Status: "active", Priority: 10, Conditions: map[string]any{"destination_port": strconv.Itoa(port), "risk_state_severity": []any{"high", "critical"}}, Action: model.PolicyAction{Decision: "deny"}},
		{ID: "allow-the-rest", TenantID: personTestTenant, Status: "active", Priority: 100, Conditions: map[string]any{"destination_port": strconv.Itoa(port)}, Action: model.PolicyAction{Decision: "allow"}},
	}
}

func carolMarkedHigh(t *testing.T) *revocation.HighRiskOverlay {
	t.Helper()
	overlay := revocation.NewHighRiskOverlay()
	if _, err := overlay.SetUserRisk(revocation.UserRisk{ID: "carol", TenantID: personTestTenant, Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	return overlay
}

func TestThePersonAssignedAtADeviceIsAskedForTheirRisk(t *testing.T) {
	ctx := context.Background()
	overlay := carolMarkedHigh(t)
	for name, c := range map[string]struct {
		req  model.DecisionRequest
		want string
	}{
		"the steer-mux OPEN: no user, the assigned person":              {model.DecisionRequest{TenantID: personTestTenant, SteeredPersonSubject: "carol-subject"}, "high"},
		"a decrypted flow: the OS account as user, the assigned person": {model.DecisionRequest{TenantID: personTestTenant, UserID: "carol", SteeredPersonSubject: "carol-subject"}, "high"},
		"an OS account named like nobody, the assigned person":          {model.DecisionRequest{TenantID: personTestTenant, UserID: "laptop-user", SteeredPersonSubject: "carol-subject"}, "high"},
		"nobody assigned, nobody named":                                 {model.DecisionRequest{TenantID: personTestTenant}, ""},
		"another person, unmarked":                                      {model.DecisionRequest{TenantID: personTestTenant, SteeredPersonSubject: "dave-subject"}, ""},
	} {
		got, err := enrichDecisionRequestWithDirectoryRisk(ctx, c.req, personTestDirectory(), overlay)
		if err != nil || got.RiskStateSeverity != c.want || got.AdminHighRisk != (c.want == "high") {
			t.Fatalf("%s: severity=%q high=%t err=%v, want %q", name, got.RiskStateSeverity, got.AdminHighRisk, err, c.want)
		}
	}
	if _, err := enrichDecisionRequestWithDirectoryRisk(ctx, model.DecisionRequest{TenantID: personTestTenant, SteeredPersonSubject: "carol-subject"}, unavailableRiskDirectory{personTestDirectory()}, overlay); err == nil {
		t.Fatal("an unreadable directory must not answer that the assigned person carries no risk")
	}
}

// The decrypt-all egress path decides every request inside an intercepted https flow.
func TestTheDecryptAllPathHoldsAPersonMarkedHighAtTheirOwnDevice(t *testing.T) {
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-carol", "carol-subject", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-dave", "dave-subject", "corp")
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	upstream := 0
	policies := riskTestPolicies(443)
	h := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{
		Evaluator: decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: personTestTenant}, Policies: policies},
		Writer:    writer, DeviceStore: devicestore.NewStore(), DeviceAuthenticatedInProcess: true,
		DecisionStore: newAccessDecisionStore(), InspectionEvents: newInspectionEventStore(),
		HighRiskOverlay: carolMarkedHigh(t),
		SteeredPeople:   newSteeredPersonResolver(reg, personTestDirectory()),
		ProxyClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			upstream++
			return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		})},
	})
	for _, c := range []struct {
		device string
		want   int
	}{{"dev-carol", http.StatusForbidden}, {"dev-dave", http.StatusNoContent}} {
		r := httptest.NewRequest(http.MethodGet, edgeplane.EdgeSWGHTTPEgressPath, nil)
		r.Header.Set(edgeplane.EdgeSWGHTTPEgressTargetURLHeader, "https://files.example/")
		// The OS account is the same name on both devices: only the assignment says whose laptop it is.
		ctx := edgeplane.WithAuthOwner(edgeplane.WithOSUser(edgeplane.WithTransportDevice(edgeplane.WithFlowTenant(r.Context(), personTestTenant), c.device), "laptop-user"), edgeplane.AuthOwner{Principal: testAuthPrincipal, Session: testAuthSession})
		ctx = edgeplane.WithPersonPrincipal(ctx, testAuthPrincipal)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(ctx))
		if w.Code != c.want {
			t.Fatalf("%s: status %d, want %d (%s)", c.device, w.Code, c.want, w.Body.String())
		}
	}
	if upstream != 1 {
		t.Fatalf("upstream reached %d times, want once (the unmarked person's device)", upstream)
	}
}

// The steer-mux OPEN is where every steered non-https flow is decided. This drives the production server.
func TestTheSteerMuxHoldsAPersonMarkedHighAtTheirOwnDevice(t *testing.T) {
	for _, c := range []struct {
		name, device, subject string
		reached               bool
	}{
		{"the marked person's device", "dev-carol", "carol-subject", false},
		{"an unmarked person's device", "dev-dave", "dave-subject", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				conn, e := ln.Accept()
				if e == nil {
					defer conn.Close()
					conn.Write([]byte("ok"))
				}
			}()
			_, portString, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(portString)
			bundle := model.PolicyBundle{TenantID: personTestTenant}
			policies := riskTestPolicies(port)
			devices := devicestore.NewStore()
			if _, err := devices.Register(model.Device{ID: c.device, TenantID: personTestTenant, DeviceTrustLevel: "managed"}, bundle, time.Now()); err != nil {
				t.Fatal(err)
			}
			writer, err := logs.NewWriter(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			handler := newServerWithConfig(serverConfig{Writer: writer, Evaluator: decision.Evaluator{PolicyBundle: bundle, Policies: policies}, PolicyStore: policy.NewStore(policies), DeviceStore: devices, HumanIdentities: personTestDirectory(), HighRiskOverlay: carolMarkedHigh(t)})
			authTestAssign(t, theIdPRegistry.Load(), personTestTenant, c.device, c.subject, "corp")
			req := httptest.NewRequest(http.MethodConnect, "/steer-mux", nil)
			cert := leafWithCN(t, c.device)
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
			req.Header.Set(postureHeaderEncryption, "true")
			req.Header.Set(postureHeaderFirewall, "true")
			w := newHijackableCONNECTResponseWriter()
			done := make(chan struct{})
			go func() { defer close(done); handler.ServeHTTP(w, req) }()
			defer func() {
				w.close()
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Error("mux did not finish")
				}
			}()
			w.clientConn.SetDeadline(time.Now().Add(5 * time.Second))
			reader := bufio.NewReader(w.clientConn)
			response, err := http.ReadResponse(reader, req)
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("mux did not open: %v", err)
			}
			if err := authTestFrame(w.clientConn, 1, 0, []byte(ln.Addr().String()+"\x00u=laptop-user a=local-test op="+testAuthPrincipal+" ls="+testAuthSession)); err != nil {
				t.Fatal(err)
			}
			_ = w.clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			reached := false
			for {
				header := make([]byte, 9)
				if _, e := io.ReadFull(reader, header); e != nil {
					break
				}
				body := make([]byte, binary.BigEndian.Uint32(header[5:]))
				if _, e := io.ReadFull(reader, body); e != nil {
					break
				}
				if header[4] == 1 && strings.Contains(string(body), "ok") {
					reached = true
					break
				}
				if header[4] == 2 {
					break
				}
			}
			if reached != c.reached {
				t.Fatalf("flow reached the destination = %t, want %t", reached, c.reached)
			}
		})
	}
}

// A person whose directory entry has passed its expiry is not the person at the device any more, though their
// status still reads active: an allow rule naming them, or their department, must stop matching.
func TestAPersonPastTheirExpiryIsNotThePersonAtTheDevice(t *testing.T) {
	now := time.Now().UTC()
	past, future := now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339)
	contractors := "Contractors"
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "gone", Source: "corp", Subject: "gone-subject", Department: &contractors, Status: "active", ExpiresAt: &past},
		model.HumanIdentity{TenantID: personTestTenant, ID: "here", Source: "corp", Subject: "here-subject", Department: &contractors, Status: "active", ExpiresAt: &future},
	)
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-gone", "gone-subject", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-here", "here-subject", "corp")
	p := newSteeredPersonResolver(reg, directory)
	gone := p.enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, personTestTenant, "dev-gone", testAuthPrincipal, now)
	if !gone.SteeredPersonUnknown || gone.SteeredPersonSubject != "" || len(gone.UserGroups) != 0 {
		t.Fatalf("a person past their expiry is still the person at the device: %+v", gone)
	}
	here := p.enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, personTestTenant, "dev-here", testAuthPrincipal, now)
	if here.SteeredPersonUnknown || here.SteeredPersonSubject != "here-subject" {
		t.Fatalf("a person before their expiry is not the person at the device: %+v", here)
	}
}
