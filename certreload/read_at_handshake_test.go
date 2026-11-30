package certreload

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// B4 (2026-11-21): a renewal written over the certificate file in place, for the same key, is presented from the
// next connection on; a file read half-written leaves the pair read before.
func TestARenewalWrittenInPlaceIsPresentedAtTheNextConnection(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certFor := func(serial int64) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "node"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Duration(serial) * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	certPath, keyPath := filepath.Join(dir, "node.crt"), filepath.Join(dir, "node.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certFor(2), 0o644); err != nil {
		t.Fatal(err)
	}
	pair, err := NewReadAtHandshake(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	serial := func() int64 {
		c, err := pair.GetClientCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return leaf.SerialNumber.Int64()
	}
	if serial() != 2 {
		t.Fatal("not the pair loaded")
	}
	found := false
	for _, f := range PresentedFiles() {
		found = found || f == certPath
	}
	if !found {
		t.Fatal("the certificate presented is not among those the fleet view is told of")
	}
	writeInPlace := func(body []byte) {
		f, err := os.OpenFile(certPath, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(body); err != nil {
			t.Fatal(err)
		}
		f.Close()
		later := time.Now().Add(time.Duration(serial()+1) * time.Second) // a distinct modification time
		_ = os.Chtimes(certPath, later, later)
	}
	writeInPlace([]byte("-----BEGIN CERTIFICATE-----\nMIIB"))
	if got := serial(); got != 2 {
		t.Fatalf("a half-written file presented serial %d", got)
	}
	writeInPlace(certFor(3))
	if got := serial(); got != 3 {
		t.Fatalf("the renewal was not presented: serial %d", got)
	}
	if c, err := pair.GetCertificate(nil); err != nil || c == nil {
		t.Fatalf("the server side does not serve the pair: %v", err)
	}
}
