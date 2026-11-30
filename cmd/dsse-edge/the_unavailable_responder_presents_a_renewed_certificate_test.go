package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ★ 2026-11-27: a year on, the responder that answers when no control plane accepts was presenting the certificate
// it had started with, which had ended; the deployment had renewed the file months before. It presents the file as
// it is at each connection.
func TestTheUnavailableResponderPresentsARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "management.crt"), filepath.Join(dir, "management.key")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, until time.Time) {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "example.test"}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: until, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		// In place, as the deployment's renewal writes it.
		if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	issue(1, time.Now().Add(time.Hour))
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	failed := make(chan error, 1)
	go func() { failed <- serveCPUnavailable(addr, certFile, keyFile) }()
	presented := func() *x509.Certificate {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the test reads what is presented
			if err == nil {
				defer conn.Close()
				return conn.ConnectionState().PeerCertificates[0]
			}
			select {
			case serr := <-failed:
				t.Fatalf("the responder stopped: %v", serr)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("the responder did not answer: %v", err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if got := presented().SerialNumber.Int64(); got != 1 {
		t.Fatalf("at start it presents serial %d", got)
	}
	// The renewal: the same key, a later end. A second apart so that the file's time changes on any filesystem.
	time.Sleep(1100 * time.Millisecond)
	issue(2, time.Now().Add(48*time.Hour))
	if got := presented(); got.SerialNumber.Int64() != 2 {
		t.Fatalf("after the deployment renewed its certificate the responder still presents serial %d, ending %s", got.SerialNumber.Int64(), got.NotAfter)
	}
}
