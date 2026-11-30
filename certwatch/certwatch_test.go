package certwatch

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func pemOf(t *testing.T, isCA bool, serial int64) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// A renewed certificate is noticed; an authority's file, a key, a file under the process's own state, and a file
// read half-written are not.
func TestARenewedCertificateIsNoticed(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	leaf, ca, key, own := filepath.Join(dir, "management.crt"), filepath.Join(dir, "management-ca.crt"), filepath.Join(dir, "management.key"), filepath.Join(state, "copy.crt")
	for path, body := range map[string][]byte{leaf: pemOf(t, false, 1), ca: pemOf(t, true, 2), key: []byte("-----BEGIN EC PRIVATE KEY-----\n"), own: pemOf(t, false, 3)} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := Leaves([]string{leaf, ca, key, own, "", leaf}, state)
	if len(files) != 1 || files[0] != leaf {
		t.Fatalf("watched %v, not the leaf alone", files)
	}
	stop := make(chan struct{})
	defer close(stop)
	noticed := make(chan string, 1)
	Watch(files, 20*time.Millisecond, stop, func(p string) error { noticed <- p; return nil })
	if err := os.WriteFile(leaf, []byte("-----BEGIN CERT"), 0o600); err != nil { // half-written
		t.Fatal(err)
	}
	select {
	case <-noticed:
		t.Fatal("a half-written file was taken for a renewal")
	case <-time.After(100 * time.Millisecond):
	}
	if err := os.WriteFile(leaf, pemOf(t, false, 4), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-noticed:
		if p != leaf {
			t.Fatalf("noticed %s", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the renewal was not noticed")
	}
	// Noticed once for each renewal, and again for the next.
	select {
	case p := <-noticed:
		t.Fatalf("one renewal was noticed twice (%s)", p)
	case <-time.After(100 * time.Millisecond):
	}
	if err := os.WriteFile(leaf, pemOf(t, false, 5), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-noticed:
	case <-time.After(2 * time.Second):
		t.Fatal("the second renewal was not noticed")
	}
}

// 0.5.0 candidate review: a renewal the process could not take (it answered an error) is offered again at
// the next look, and one it took is not.
func TestARenewalNotTakenIsOfferedAgain(t *testing.T) {
	dir := t.TempDir()
	leaf := filepath.Join(dir, "transport.crt")
	if err := os.WriteFile(leaf, pemOf(t, false, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	offers := make(chan struct{}, 16)
	fail := make(chan bool, 1)
	fail <- true
	Watch([]string{leaf}, 15*time.Millisecond, stop, func(string) error {
		offers <- struct{}{}
		select {
		case <-fail:
			return errors.New("the state directory is full")
		default:
			return nil
		}
	})
	if err := os.WriteFile(leaf, pemOf(t, false, 2), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-offers:
		case <-time.After(2 * time.Second):
			t.Fatalf("offer %d of the renewal did not come (a failed take-up was not offered again)", i+1)
		}
	}
	select {
	case <-offers:
		t.Fatal("a renewal that was taken was offered again")
	case <-time.After(150 * time.Millisecond):
	}
}

// 0.5.0 candidate re-review: WatchFromTheStart counts nothing as taken at the start — a file whose certificate was
// there before the watch began is offered at the first look, and again until it is taken — where Watch counts it taken.
func TestWatchFromTheStartOffersWhatWasThereBefore(t *testing.T) {
	dir := t.TempDir()
	leaf := filepath.Join(dir, "transport.crt")
	if err := os.WriteFile(leaf, pemOf(t, false, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	fromStart, plain := make(chan struct{}, 16), make(chan struct{}, 16)
	takes := 0
	WatchFromTheStart([]string{leaf}, 15*time.Millisecond, stop, func(string) error {
		fromStart <- struct{}{}
		if takes++; takes < 2 {
			return errors.New("waits")
		}
		return nil
	})
	Watch([]string{leaf}, 15*time.Millisecond, stop, func(string) error { plain <- struct{}{}; return nil })
	for i := 0; i < 2; i++ {
		select {
		case <-fromStart:
		case <-time.After(2 * time.Second):
			t.Fatalf("offer %d of what was there before the start did not come", i+1)
		}
	}
	select {
	case <-fromStart:
		t.Fatal("offered again after it was taken")
	case <-plain:
		t.Fatal("Watch offered what was there before the start")
	case <-time.After(150 * time.Millisecond):
	}
}
