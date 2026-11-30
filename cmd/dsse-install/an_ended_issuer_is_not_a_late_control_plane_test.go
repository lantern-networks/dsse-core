package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The exception that lets a renewal reach a control plane whose certificate ended verifies the chain as of the
// moment before it ended. That moment is also before anything above it ended since — so a control plane whose
// issuing authority has ended was let through as if it were merely late. Only the peer's own certificate may
// have ended; everything above it is in force now.
func TestTheEndedCertificateExceptionIsForThePeersOwnCertificateOnly(t *testing.T) {
	now := time.Now()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: now.Add(-100 * time.Hour),
		NotAfter: now.Add(100 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	roots := x509.NewCertPool()
	roots.AddCert(root)

	issuing := func(until time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "issuing"}, NotBefore: now.Add(-90 * time.Hour),
			NotAfter: until, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert, key
	}
	presented := func(issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, leafUntil time.Time) tls.ConnectionState {
		leaf := serverLeaf(t, issuer, issuerKey, now.Add(-80*time.Hour), leafUntil, "admin.example.test")
		parsed, _ := x509.ParseCertificate(leaf.Certificate[0])
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed, issuer}}
	}
	leafEnded := now.Add(-2 * time.Hour)

	// Late: the control plane's own certificate ended, its issuer is in force.
	inForce, inForceKey := issuing(now.Add(50 * time.Hour))
	ended, err := verifyDeploymentPeerAllowingEnded(presented(inForce, inForceKey, leafEnded), "admin.example.test", roots, now)
	if err != nil || ended.IsZero() {
		t.Fatalf("a control plane that is only late was refused: ended=%v err=%v", ended, err)
	}

	// Not late: the issuer ended too — after the control plane's certificate did, so the chain was whole at the
	// moment the exception looks back to.
	gone, goneKey := issuing(now.Add(-1 * time.Hour))
	_, err = verifyDeploymentPeerAllowingEnded(presented(gone, goneKey, leafEnded), "admin.example.test", roots, now)
	if err == nil {
		t.Fatal("a control plane whose issuing authority has ended was accepted as one that is late to renew")
	}
	if !strings.Contains(err.Error(), "an authority above it has ended") {
		t.Fatalf("refused, but not for the reason: %v", err)
	}

	// And nothing else changed: a certificate in force is accepted with no ended time.
	if ended, err := verifyDeploymentPeerAllowingEnded(presented(inForce, inForceKey, now.Add(10*time.Hour)), "admin.example.test", roots, now); err != nil || !ended.IsZero() {
		t.Fatalf("a certificate in force: ended=%v err=%v", ended, err)
	}
}
