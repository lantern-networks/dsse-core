package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A control plane that checks its caller's certificate at every request, as the machine routes do, and an Edge
// whose certificate is renewed while its connection stays open: the request made after the first certificate ended
// is answered, on a new connection that presents the renewed one.
func TestARequestAfterTheCertificateEndedIsMadeOnANewConnection(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "edge ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	issue := func(serial int64, notAfter time.Time) *tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "dsse-edge-fleet"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	firstEnds := time.Now().Add(3 * time.Second).Truncate(time.Second)
	first, renewed := issue(2, firstEnds), issue(3, time.Now().Add(time.Hour))

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaf := r.TLS.PeerCertificates[0]
		mu.Lock()
		seen = append(seen, leaf.SerialNumber.String())
		mu.Unlock()
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			http.Error(w, "this request presents no Edge certificate", http.StatusForbidden)
			return
		}
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()

	var held atomic.Pointer[tls.Certificate]
	held.Store(first)
	var handshakes atomic.Int32
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(srv.Certificate())
	client := &http.Client{Timeout: 10 * time.Second, Transport: edgeTransport(&tls.Config{RootCAs: serverRoots,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			handshakes.Add(1)
			return held.Load(), nil
		}})}
	ask := func() int {
		t.Helper()
		resp, err := client.Post(srv.URL+"/tenant-edge-material", "application/json", strings.NewReader(`{"tenants":[]}`))
		if err != nil {
			t.Fatalf("the request failed: %v", err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	if got := ask(); got != http.StatusOK {
		t.Fatalf("the first request: %d", got)
	}
	// The renewal lands while the connection is open and in use.
	held.Store(renewed)
	if got := ask(); got != http.StatusOK {
		t.Fatalf("the second request: %d", got)
	}
	if n := handshakes.Load(); n != 1 {
		t.Fatalf("before its certificate ends a connection is kept: %d connections were made for two requests", n)
	}
	time.Sleep(time.Until(firstEnds.Add(1500 * time.Millisecond)))
	if got := ask(); got != http.StatusOK {
		t.Fatalf("the request after the first certificate ended was answered %d: it went on the connection that "+
			"presented the ended certificate (the server saw serials %v)", got, seen)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"2", "2", "3"}; strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("the control plane saw certificates %v, want %v", seen, want)
	}
}

// A transport with nothing to present is left as it was.
func TestATransportWithoutACertificateIsLeftAlone(t *testing.T) {
	if tr := edgeTransport(nil); tr.DialTLSContext != nil {
		t.Fatal("a transport with no TLS configuration was given a TLS dial")
	}
}
