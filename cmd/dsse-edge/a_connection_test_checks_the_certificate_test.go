package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/internalca"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tunnel"
)

type certTrustTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCertTrustTestCA(t *testing.T, name string) certTrustTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certTrustTestCA{cert: cert, key: key}
}

func (ca certTrustTestCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

// leaf issues a server certificate for host, valid from notBefore to notAfter. A nil issuer signs it with its own key.
func certTrustTestLeaf(t *testing.T, issuer *certTrustTestCA, host string, notBefore, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host},
		NotBefore: notBefore, NotAfter: notAfter, DNSNames: []string{host},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// The connection test checks the certificate the internal site presented, the way the DSSE Edge checks it when it
// connects to the site itself: against public CAs and the CAs this organization added, for the name tested.
func TestTheConnectionTestSaysWhetherTheSiteCertificateIsTrusted(t *testing.T) {
	const host, tenant = "jira.internal.example.com", "tenant_lab_001"
	now := time.Now()
	internal := newCertTrustTestCA(t, "Example Internal CA")
	unknown := newCertTrustTestCA(t, "Somebody Else's CA")
	public := newCertTrustTestCA(t, "Example Public Root")
	store, err := internalca.NewStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(internalca.Authority{ID: "ica-1", TenantID: tenant, Name: "Head office CA", CertificatePEM: internal.pem()}, now); err != nil {
		t.Fatal(err)
	}
	// The same CA added by another organization is that organization's alone.
	if _, err := store.Upsert(internalca.Authority{ID: "ica-2", TenantID: "tenant_other", Name: "Their CA", CertificatePEM: unknown.pem()}, now); err != nil {
		t.Fatal(err)
	}
	publicRoots := x509.NewCertPool()
	publicRoots.AddCert(public.cert)
	valid := func(issuer *certTrustTestCA, name string) []string {
		return []string{certTrustTestLeaf(t, issuer, name, now.Add(-time.Hour), now.Add(24*time.Hour))}
	}
	for _, tc := range []struct {
		name        string
		chain       []string
		wantTrusted bool
		wantReason  string
		wantCA      string
	}{
		{"self-signed", valid(nil, host), false, certificateUnknownAuthority, ""},
		{"issued by a CA nobody added", valid(&unknown, host), false, certificateUnknownAuthority, ""},
		{"issued by the CA this organization added", valid(&internal, host), true, certificateTrustedInternalCA, "Head office CA"},
		{"issued by a public CA", valid(&public, host), true, certificateTrustedPublic, ""},
		{"issued for another name", valid(&internal, "wiki.internal.example.com"), false, certificateNameMismatch, ""},
		{"expired", []string{certTrustTestLeaf(t, &internal, host, now.Add(-48*time.Hour), now.Add(-time.Hour))}, false, certificateExpired, ""},
		{"not valid yet", []string{certTrustTestLeaf(t, &internal, host, now.Add(time.Hour), now.Add(48*time.Hour))}, false, certificateNotYetValid, ""},
		{"no chain reported", nil, false, certificateChainNotReported, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := reachabilityResult{Destination: reachabilityTarget{Host: host, Port: 443},
				Probe: &tunnel.ProbeResult{Host: host, TLS: tunnel.ProbeLayerResult{Attempted: true, OK: true},
					TLSCert: &tunnel.ProbeTLSCertInfo{Subject: host, Chain: tc.chain}}}
			judgeReachabilityCertificate(&result, store, tenant, publicRoots, now)
			got := result.CertificateTrust
			if got == nil || got.Trusted != tc.wantTrusted || got.Reason != tc.wantReason || got.InternalCA != tc.wantCA {
				t.Fatalf("trust = %+v, want trusted=%v reason=%s ca=%q", got, tc.wantTrusted, tc.wantReason, tc.wantCA)
			}
			if result.Probe.TLSCert.Chain != nil {
				t.Fatal("the chain was sent on to the screen")
			}
		})
	}
	// Without a completed handshake there is nothing to judge.
	result := reachabilityResult{Probe: &tunnel.ProbeResult{TLS: tunnel.ProbeLayerResult{Attempted: true}}}
	judgeReachabilityCertificate(&result, store, tenant, publicRoots, now)
	if result.CertificateTrust != nil {
		t.Fatalf("a failed handshake was judged: %+v", result.CertificateTrust)
	}
}

// Through the route: the connector reports the chain, and the answer carries the verdict and not the chain.
func TestTheConnectionTestRouteJudgesTheReportedChain(t *testing.T) {
	const appID, host = "app_reach_cert_001", "jira.internal.example.com"
	internal := newCertTrustTestCA(t, "Example Internal CA")
	store, err := internalca.NewStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(internalca.Authority{ID: "ica-1", TenantID: reachabilityTestTenant, Name: "Head office CA", CertificatePEM: internal.pem()}, time.Now()); err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{
		ID: "conn_reach_cert", TenantID: reachabilityTestTenant, ConnectorGroupID: "cgrp_lab_001", Name: "Tokyo DC",
		EdgeRegionID: "local", EdgeClusterID: "local-edge-001", ApplicationIDs: []string{appID},
		PrivateBaseURL: "http://connector.local", Status: "registered", Metadata: map[string]any{},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	tunnelManager := tunnel.NewManagerWithRequestTimeout(2 * time.Second)
	session, _ := tunnelManager.Register("conn_reach_cert", "tun_reach_cert", tunnel.NewInProcessConn(clientRaw, true))
	serverTunnelConn := tunnel.NewInProcessConn(serverRaw, false)
	go func() { _ = session.Run() }()
	leaf := certTrustTestLeaf(t, &internal, host, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	go func() {
		for {
			var f tunnel.Frame
			if err := serverTunnelConn.ReadJSON(&f); err != nil {
				return
			}
			if f.Type != tunnel.FrameProbeRequest {
				continue
			}
			_ = serverTunnelConn.WriteJSON(tunnel.Frame{Type: tunnel.FrameProbeResult, RequestID: f.RequestID, TunnelID: f.TunnelID,
				Probe: &tunnel.ProbeResult{Host: f.Host, Port: f.Port, Protocol: f.ProbeProtocol, Reachable: true,
					DNS: tunnel.ProbeLayerResult{Attempted: true, OK: true}, TCP: tunnel.ProbeLayerResult{Attempted: true, OK: true},
					TLS: tunnel.ProbeLayerResult{Attempted: true, OK: true}, HTTP: tunnel.ProbeLayerResult{Attempted: true, OK: true},
					HTTPStatus: 200, TLSCert: &tunnel.ProbeTLSCertInfo{Subject: host, Issuer: "Example Internal CA", Chain: []string{leaf}}}})
		}
	}()
	handler := newServerWithConfig(serverConfig{
		Evaluator: testEvaluatorWithPolicies(nil), Writer: writer, Registry: registry, TunnelManager: tunnelManager,
		RouteProfiles: map[string]edgeplane.ApplicationRouteProfile{
			appID: {Destination: host, DestinationPort: 443, Protocol: "tcp", ServiceFamily: "https", DestinationRole: "private_app", ApplicationSensitivity: "medium"},
		},
		InternalCAs: store,
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/admin/applications/"+appID+"/reachability", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("reachability status = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), leaf[:40]) {
		t.Fatal("the answer carries the certificate")
	}
	var resp reachabilityResult
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.CertificateTrust == nil || !resp.CertificateTrust.Trusted || resp.CertificateTrust.Reason != certificateTrustedInternalCA ||
		resp.CertificateTrust.InternalCA != "Head office CA" {
		t.Fatalf("certificate trust = %+v", resp.CertificateTrust)
	}
}
