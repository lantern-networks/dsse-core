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
	"os"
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
)

const personTestTenant = "tenant_person_at_device"

func personTestDirectory() *humanidentity.HumanIdentityDirectoryStore {
	contractors, finance := "Contractors", "Finance"
	return humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "carol", Source: "corp", Subject: "carol-subject", Department: &contractors, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "dave", Source: "corp", Subject: "dave-subject", Department: &finance, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "erin", Source: "corp", Subject: "erin-subject", Department: &contractors, Status: "suspended"},
	)
}

func TestThePersonAtASteeredDeviceIsTheAssignedOne(t *testing.T) {
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-carol", "carol-subject", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-erin", "erin-subject", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-shared", "dave-subject", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-shared", "carol-subject", "other") // two connections disagree
	p := newSteeredPersonResolver(reg, personTestDirectory())
	now := time.Now()
	enrich := func(device, principal string) model.DecisionRequest {
		return p.enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant, SubjectUserID: "carol-subject"}, personTestTenant, device, principal, now)
	}

	got := enrich("dev-carol", testAuthPrincipal)
	if got.SteeredPersonUnknown || got.SteeredPersonSubject != "carol-subject" || len(got.UserGroups) != 1 || got.UserGroups[0] != "Contractors" {
		t.Fatalf("assigned person = %q unknown=%t groups=%v, want carol-subject in Contractors", got.SteeredPersonSubject, got.SteeredPersonUnknown, got.UserGroups)
	}
	for name, req := range map[string]model.DecisionRequest{
		"another OS account on the device":         enrich("dev-carol", "windows:S-1-5-21-100-200-300-1002"),
		"a device nobody assigned":                 enrich("dev-unassigned", testAuthPrincipal),
		"two IdP connections naming two people":    enrich("dev-shared", testAuthPrincipal),
		"a person the directory lists as inactive": enrich("dev-erin", testAuthPrincipal),
		"no OS account reported":                   enrich("dev-carol", ""),
	} {
		if !req.SteeredPersonUnknown || req.SteeredPersonSubject != "" || len(req.UserGroups) != 0 {
			t.Fatalf("%s: person = %q unknown=%t groups=%v, want unknown", name, req.SteeredPersonSubject, req.SteeredPersonUnknown, req.UserGroups)
		}
	}
	if got := newSteeredPersonResolver(reg, nil).enrich(context.Background(), model.DecisionRequest{}, personTestTenant, "dev-carol", testAuthPrincipal, now); !got.SteeredPersonUnknown {
		t.Fatal("a directory that cannot be read must leave the person unknown")
	}
	var nilResolver *steeredPersonResolver
	if got := nilResolver.enrichFromContext(edgeplane.WithFlowTenant(edgeplane.WithTransportDevice(context.Background(), "dev-carol"), personTestTenant), model.DecisionRequest{TenantID: personTestTenant}, now); !got.SteeredPersonUnknown {
		t.Fatal("a steered flow with no resolver must be unknown, not unnamed")
	}
	if got := p.enrichFromContext(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, now); got.SteeredPersonUnknown || got.SteeredPersonSubject != "" {
		t.Fatal("a request with no steered device must be left as it is")
	}
}

// The policies an Internet Access rule "deny Contractors" compiles to (see policyrule.CompileEgressPolicies):
// one for the group, one for a steered flow whose person is unknown, and an allow for everything else.
func personTestPolicies(port int) []model.Policy {
	return []model.Policy{
		{ID: "rule-egress-deny-contractors-any-s0", TenantID: personTestTenant, Status: "active", Priority: 10, Conditions: map[string]any{"destination_port": strconv.Itoa(port), "user_groups": []any{"Contractors"}}, Action: model.PolicyAction{Decision: "deny"}},
		{ID: "rule-egress-deny-contractors-any-s1", TenantID: personTestTenant, Status: "active", Priority: 10, Conditions: map[string]any{"destination_port": strconv.Itoa(port), "steered_person_unknown": []any{"true"}}, Action: model.PolicyAction{Decision: "deny"}},
		{ID: "allow-the-rest", TenantID: personTestTenant, Status: "active", Priority: 100, Conditions: map[string]any{"destination_port": strconv.Itoa(port)}, Action: model.PolicyAction{Decision: "allow"}},
	}
}

// The steer-mux OPEN is where every steered non-https flow is decided. This drives the production server.
func TestTheSteerMuxDecidesARuleNamingPeopleByTheAssignedPerson(t *testing.T) {
	for _, c := range []struct {
		name, device, subject string
		reached               bool
	}{
		{"a contractor's device", "dev-carol", "carol-subject", false},
		{"a finance device", "dev-dave", "dave-subject", true},
		{"a device nobody assigned, its OS account named like the contractor", "dev-nobody", "", false},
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
			policies := personTestPolicies(port)
			devices := devicestore.NewStore()
			if _, err := devices.Register(model.Device{ID: c.device, TenantID: personTestTenant, DeviceTrustLevel: "managed"}, bundle, time.Now()); err != nil {
				t.Fatal(err)
			}
			writer, err := logs.NewWriter(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			handler := newServerWithConfig(serverConfig{Writer: writer, Evaluator: decision.Evaluator{PolicyBundle: bundle, Policies: policies}, PolicyStore: policy.NewStore(policies), DeviceStore: devices, HumanIdentities: personTestDirectory()})
			if c.subject != "" {
				authTestAssign(t, theIdPRegistry.Load(), personTestTenant, c.device, c.subject, "corp")
			}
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
			// The OS account is named like the contractor's IdP subject in every case: only an assignment counts.
			if err := authTestFrame(w.clientConn, 1, 0, []byte(ln.Addr().String()+"\x00u=carol-subject a=local-test op="+testAuthPrincipal+" ls="+testAuthSession)); err != nil {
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

// The decrypt-all egress path decides every request inside an intercepted https flow.
func TestTheDecryptAllPathDecidesARuleNamingPeopleByTheAssignedPerson(t *testing.T) {
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-carol", "carol-subject", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-dave", "dave-subject", "corp")
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	upstream := 0
	policies := personTestPolicies(443)
	h := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{
		Evaluator: decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: personTestTenant}, Policies: policies},
		Writer:    writer, DeviceStore: devicestore.NewStore(), DeviceAuthenticatedInProcess: true,
		DecisionStore: newAccessDecisionStore(), InspectionEvents: newInspectionEventStore(),
		SteeredPeople: newSteeredPersonResolver(reg, personTestDirectory()),
		ProxyClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			upstream++
			return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		})},
	})
	for _, c := range []struct {
		device string
		want   int
	}{{"dev-carol", http.StatusForbidden}, {"dev-dave", http.StatusNoContent}, {"dev-nobody", http.StatusForbidden}} {
		r := httptest.NewRequest(http.MethodGet, edgeplane.EdgeSWGHTTPEgressPath, nil)
		r.Header.Set(edgeplane.EdgeSWGHTTPEgressTargetURLHeader, "https://files.example/")
		ctx := edgeplane.WithAuthOwner(edgeplane.WithOSUser(edgeplane.WithTransportDevice(edgeplane.WithFlowTenant(r.Context(), personTestTenant), c.device), "carol-subject"), edgeplane.AuthOwner{Principal: testAuthPrincipal, Session: testAuthSession})
		ctx = edgeplane.WithPersonPrincipal(ctx, testAuthPrincipal)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(ctx))
		if w.Code != c.want {
			t.Fatalf("%s: status %d, want %d (%s)", c.device, w.Code, c.want, w.Body.String())
		}
	}
	if upstream != 1 {
		t.Fatalf("upstream reached %d times, want once (the finance device)", upstream)
	}
}

// An https flow is decided again after decryption, from the route the steer-mux OPEN builds. The route must
// carry the account the OPEN cleared for the person lookup, or every decrypted flow's person is unknown.
// (The OPEN decision is driven end to end above; the decrypted half is driven from its context in
// TestTheDecryptAllPathDecidesARuleNamingPeopleByTheAssignedPerson and edgeplane's crossing test.)
func TestTheSteerMuxRouteCarriesThePersonPrincipal(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	i := strings.Index(text, `BuiltBy: "steer-mux"`)
	if i < 0 {
		t.Fatal("the steer-mux route was not found")
	}
	start := strings.LastIndex(text[:i], "edgeplane.NetworkExtensionRuntimeCopyTCPRoute{")
	if start < 0 || !strings.Contains(text[start:i], "PersonPrincipal: personPrincipal") {
		t.Fatal("the steer-mux route does not carry the cleared person principal")
	}
}

// A tenant's assignments are reused for a short time, so a busy device does not read a shared registry on
// every flow; a change reaches decisions once that time has passed.
func TestAnAssignmentChangeReachesDecisionsWithinTenSeconds(t *testing.T) {
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-carol", "carol-subject", "corp")
	p := newSteeredPersonResolver(reg, personTestDirectory())
	start := time.Now()
	ask := func(at time.Time) model.DecisionRequest {
		return p.enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, personTestTenant, "dev-new", testAuthPrincipal, at)
	}
	if got := ask(start); !got.SteeredPersonUnknown {
		t.Fatal("an unassigned device had a person")
	}
	authTestAssign(t, reg, personTestTenant, "dev-new", "dave-subject", "corp")
	if got := ask(start.Add(time.Second)); !got.SteeredPersonUnknown {
		t.Fatal("the assignments were read again within the reuse time")
	}
	if got := ask(start.Add(steeredPersonAssignmentsTTL + time.Second)); got.SteeredPersonSubject != "dave-subject" {
		t.Fatalf("a new assignment did not reach decisions after the reuse time: %+v", got.SteeredPersonSubject)
	}
}
