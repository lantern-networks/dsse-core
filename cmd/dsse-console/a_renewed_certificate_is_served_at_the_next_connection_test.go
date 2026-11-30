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
	"os"
	"path/filepath"
	"testing"
	"time"
)

// B4 (2026-11-21): the deployment renews the Console's server certificate in place, for the same key; the Console
// serves the renewal from the next connection, with no restart.
func TestTheConsoleServesARenewalAtTheNextConnection(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certFor := func(serial int64) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "console"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Duration(serial) * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	certPath, keyPath := filepath.Join(dir, "console-server.crt"), filepath.Join(dir, "console-server.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certFor(2), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{}
	if err := serveCertificateReadAtHandshake(cfg, certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	serial := func() int64 {
		if cfg.GetCertificate == nil {
			t.Fatal("the Console's certificate is not read at each connection")
		}
		c, err := cfg.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		return leaf.SerialNumber.Int64()
	}
	if serial() != 2 {
		t.Fatal("not the certificate configured")
	}
	f, err := os.OpenFile(certPath, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(certFor(3))
	f.Close()
	later := time.Now().Add(time.Minute)
	_ = os.Chtimes(certPath, later, later)
	if serial() != 3 {
		t.Fatal("the renewal was not served at the next connection")
	}
}
