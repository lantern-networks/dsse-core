package main

import (
	"crypto"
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

	"github.com/lantern-networks/dsse-core/certreload"
)

// renewalForTest signs again, for the key in keyPEM, the certificate a renewal service would write: same name, later
// serial, later end.
func renewalForTest(t *testing.T, keyPEM string, serial int64) string {
	t.Helper()
	block, _ := pem.Decode([]byte(keyPEM))
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := k.(crypto.Signer)
	c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "node.test"}, DNSNames: []string{"node.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// writeInPlaceForTest rewrites a file where it is, as the renewal service does (the services bind it by inode).
func writeInPlaceForTest(t *testing.T, path, body string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(body); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func servedSerialForTest(t *testing.T, r *certreload.ReloadableCert) int64 {
	t.Helper()
	c, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.SerialNumber.Int64()
}

// B4 (2026-11-21): the renewal service writes a renewal over the deployment's issued certificate; a running node takes
// it into its own copy, keeps the copy in force in its history, and serves the renewal from the next connection —
// with no restart.
func TestARenewalIsServedWhileTheNodeRuns(t *testing.T) {
	deployment, state := t.TempDir(), t.TempDir()
	issuedCert, issuedKey := filepath.Join(deployment, "management.crt"), filepath.Join(deployment, "management.key")
	c1, k1 := rotationRecoveryPair(t, 20)
	if err := os.WriteFile(issuedCert, []byte(c1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedKey, []byte(k1), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	takeUpRenewedServedPairsWhileRunning(state, [][2]string{{issuedCert, issuedKey}, {"", ""}}, 20*time.Millisecond, stop)
	liveCert, liveKey := servedPairKeptByThisNode(state, issuedCert, issuedKey, time.Now().UTC())
	served, err := certreload.NewReloadableCert(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	certreload.RegisterReloadable(served)
	t.Cleanup(func() { certreload.UnregisterReloadable(served) }) // what the listeners present is shared by every test
	if servedSerialForTest(t, served) != 20 {
		t.Fatal("not serving the issued pair")
	}
	writeInPlaceForTest(t, issuedCert, renewalForTest(t, k1, 21))
	deadline := time.Now().Add(3 * time.Second)
	for servedSerialForTest(t, served) != 21 {
		if time.Now().After(deadline) {
			t.Fatal("the renewal was not served while the node ran")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if kept, err := listRetainedCertificates(liveCert, "management"); err != nil || len(kept) != 1 {
		t.Fatalf("the copy in force was not kept before the renewal replaced it: %v %v", kept, err)
	}
}

// B4 (2026-11-21): a yearly renewal of the issued pair does not put it back over a certificate the operator chose from
// the Console. Rolled back to the pair taken from the deployment, the node takes renewals again; a pair the installer
// issues for another key is still the installer's newer decision.
func TestARenewalDoesNotUndoAReplacementMadeHere(t *testing.T) {
	deployment, state := t.TempDir(), t.TempDir()
	issuedCert, issuedKey := filepath.Join(deployment, "management.crt"), filepath.Join(deployment, "management.key")
	c1, k1 := rotationRecoveryPair(t, 30)
	if err := os.WriteFile(issuedCert, []byte(c1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedKey, []byte(k1), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	liveCert, liveKey := servedPairKeptByThisNode(state, issuedCert, issuedKey, now)
	c2, k2 := rotationRecoveryPair(t, 31)
	if err := saveNamedCertPair(liveCert, liveKey, []byte(c2), []byte(k2)); err != nil {
		t.Fatal(err)
	}
	renewed := renewalForTest(t, k1, 32)
	writeInPlaceForTest(t, issuedCert, renewed)
	servedPairKeptByThisNode(state, issuedCert, issuedKey, now)
	if got, _ := os.ReadFile(liveCert); string(got) != c2 {
		t.Fatal("a renewal of the issued pair replaced the certificate the operator chose")
	}
	// Rolled back to the pair taken from the deployment: renewals are taken again.
	if err := saveNamedCertPair(liveCert, liveKey, []byte(c1), []byte(k1)); err != nil {
		t.Fatal(err)
	}
	servedPairKeptByThisNode(state, issuedCert, issuedKey, now)
	if got, _ := os.ReadFile(liveCert); string(got) != renewed {
		t.Fatal("a node serving the deployment's pair did not take its renewal")
	}
	// The operator replaces it again, and the installer issues a pair for another key: that is taken.
	if err := saveNamedCertPair(liveCert, liveKey, []byte(c2), []byte(k2)); err != nil {
		t.Fatal(err)
	}
	c3, k3 := rotationRecoveryPair(t, 33)
	writeInPlaceForTest(t, issuedCert, c3)
	writeInPlaceForTest(t, issuedKey, k3)
	servedPairKeptByThisNode(state, issuedCert, issuedKey, now)
	if got, _ := os.ReadFile(liveCert); string(got) != c3 {
		t.Fatal("a pair the installer issued for another key was not taken")
	}
}

// 0.5.0 candidate review: a renewal the node could not take into its copy (its state directory would not
// take the write) is tried again at the next look, and served once it can be — the file does not have to change again.
func TestARenewalTheNodeCouldNotTakeIsTriedAgain(t *testing.T) {
	deployment, state := t.TempDir(), t.TempDir()
	issuedCert, issuedKey := filepath.Join(deployment, "management.crt"), filepath.Join(deployment, "management.key")
	c1, k1 := rotationRecoveryPair(t, 40)
	if err := os.WriteFile(issuedCert, []byte(c1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedKey, []byte(k1), 0o600); err != nil {
		t.Fatal(err)
	}
	liveCert, liveKey := servedPairKeptByThisNode(state, issuedCert, issuedKey, time.Now().UTC())
	served, err := certreload.NewReloadableCert(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	certreload.RegisterReloadable(served)
	t.Cleanup(func() { certreload.UnregisterReloadable(served) })
	copyDir := filepath.Dir(liveCert)
	if err := os.Chmod(copyDir, 0o500); err != nil { // the node's copy cannot be written for now
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(copyDir, 0o700) })
	stop := make(chan struct{})
	defer close(stop)
	takeUpRenewedServedPairsWhileRunning(state, [][2]string{{issuedCert, issuedKey}}, 20*time.Millisecond, stop)
	writeInPlaceForTest(t, issuedCert, renewalForTest(t, k1, 41))
	time.Sleep(150 * time.Millisecond)
	if servedSerialForTest(t, served) != 40 {
		t.Skip("the copy was written although its directory is read only (running as root?)")
	}
	if err := os.Chmod(copyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for servedSerialForTest(t, served) != 41 {
		if time.Now().After(deadline) {
			t.Fatal("a renewal the node could not take at first was not taken once it could be")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// 0.5.0 candidate review: when a listener cannot read the renewal (ReloadAll answers an error), the
// renewal is offered again at the next look, so the listener reads it once it can — the watched file does not have
// to change again.
func TestARenewalAListenerCouldNotReadIsReadAgain(t *testing.T) {
	deployment, state, other := t.TempDir(), t.TempDir(), t.TempDir()
	issuedCert, issuedKey := filepath.Join(deployment, "management.crt"), filepath.Join(deployment, "management.key")
	c1, k1 := rotationRecoveryPair(t, 50)
	if err := os.WriteFile(issuedCert, []byte(c1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedKey, []byte(k1), 0o600); err != nil {
		t.Fatal(err)
	}
	liveCert, liveKey := servedPairKeptByThisNode(state, issuedCert, issuedKey, time.Now().UTC())
	served, err := certreload.NewReloadableCert(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	certreload.RegisterReloadable(served)
	t.Cleanup(func() { certreload.UnregisterReloadable(served) })
	// Another listener, whose pair is missing for now: every ReloadAll fails while it is.
	oc, ok := rotationRecoveryPair(t, 60)
	otherCert, otherKey := filepath.Join(other, "other.crt"), filepath.Join(other, "other.key")
	if err := os.WriteFile(otherCert, []byte(oc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherKey, []byte(ok), 0o600); err != nil {
		t.Fatal(err)
	}
	listener, err := certreload.NewReloadableCert(otherCert, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	certreload.RegisterReloadable(listener)
	t.Cleanup(func() { certreload.UnregisterReloadable(listener) })
	if err := os.Remove(otherCert); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	takeUpRenewedServedPairsWhileRunning(state, [][2]string{{issuedCert, issuedKey}}, 20*time.Millisecond, stop)
	writeInPlaceForTest(t, issuedCert, renewalForTest(t, k1, 51))
	time.Sleep(150 * time.Millisecond)
	nc, nk := rotationRecoveryPair(t, 61)
	if err := os.WriteFile(otherKey, []byte(nk), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherCert, []byte(nc), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for servedSerialForTest(t, listener) != 61 {
		if time.Now().After(deadline) {
			t.Fatal("after a failed reload, the listeners were not read again until the file changes again")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if servedSerialForTest(t, served) != 51 {
		t.Fatal("the renewal is not served")
	}
}
