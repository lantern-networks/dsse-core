package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// useTheFleetCredentialForTest makes secret the fleet's credential for the rest of the test (fourteenth review of
// 2026-11-20: the fleet's credential is the deployment's secret, not a token an administrator mints). The identity
// it authenticates as carries tenant and the scopes given — all of them when none are, so that a test whose one
// token both administers and pulls goes on doing both.
func useTheFleetCredentialForTest(t *testing.T, secret, tenant string, scopes ...string) {
	t.Helper()
	previous := theFleetsCredential.Load()
	t.Cleanup(func() { theFleetsCredential.Store(previous) })
	theFleetsCredentialForTest(secret, tenant, scopes...)
}

// theFleetsCredentialForTest is useTheFleetCredentialForTest for a process started for one test, which ends with it.
func theFleetsCredentialForTest(secret, tenant string, scopes ...string) {
	if len(scopes) == 0 {
		scopes = []string{"*"}
	}
	theFleetsCredential.Store(&fleetCredential{secret: secret, tenant: tenant, scopes: scopes})
}

// theOperatorsEdgeCAForTest makes a new CA the operator's Edge CA (-audit-ingest-client-ca) for the rest of the test:
// where the map of Edges is set, an Edge is a certificate it issued, at every machine door (fifteenth review of
// 2026-11-20). It returns the CA and a pool trusting it.
func theOperatorsEdgeCAForTest(t *testing.T) (testCA, *x509.CertPool) {
	t.Helper()
	ca := makeTestCA(t, t.TempDir(), "operator-edge-ca", 901)
	pemBytes, err := os.ReadFile(ca.pemPath)
	if err != nil {
		t.Fatal(err)
	}
	previous := auditIngestOperatorRoots.Load()
	if !setAuditIngestOperatorCAPEM(pemBytes) {
		t.Fatal("the operator's Edge CA was not loaded")
	}
	t.Cleanup(func() { auditIngestOperatorRoots.Store(previous) })
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return ca, pool
}

// requestFromTheOperatorsEdgeForTest is a request whose client certificate, named cn, the operator's Edge CA issued
// and the listener verified.
func requestFromTheOperatorsEdgeForTest(t *testing.T, method, target, cn string) *http.Request {
	t.Helper()
	ca, pool := theOperatorsEdgeCAForTest(t)
	chains := leafSignedBy(t, ca, cn, pool)
	if len(chains) == 0 {
		t.Fatal("the Edge's certificate does not verify against the operator's Edge CA")
	}
	r := httptest.NewRequest(method, target, nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: chains[0][:1], VerifiedChains: chains}
	return r
}
