package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/authrollout"
	"github.com/lantern-networks/dsse-core/certrenewal"
)

// B4 (2026-11-21): the census names a member by its certificate's public key, so a member whose certificate the
// minting machine signed again — the same key, later — reports as the same member; a certificate of another key,
// from the same authority, is still a stranger.
func TestARenewedMemberCertificateIsTheSameMember(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Store CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	issue := func(cn string) *x509.Certificate {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().AddDate(0, -9, 0),
			NotAfter: time.Now().AddDate(0, 3, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert
	}
	member := issue("dsse-auth-rollout-node-edge")
	renewed, err := certrenewal.Resign(member, ca, caKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	another := issue("dsse-auth-rollout-node-edge")

	runtime, m := rolloutFixture(t)
	sum := sha256.Sum256(member.RawSubjectPublicKeyInfo)
	m.Members[1].PublicKeySHA256 = hex.EncodeToString(sum[:])
	if e := runtime.authority.Configure(context.Background(), 0, m); e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	registerAuthRolloutRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, runtime)
	report := func(cert *x509.Certificate) int {
		raw, _ := json.Marshal(authrollout.Report{Generation: 1, NodeID: "edge", Version: "next", Features: []string{authrollout.EvidenceFeature}})
		r := httptest.NewRequest("POST", "/fleet-capabilities/report", bytes.NewReader(raw))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert, ca}}}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	if code := report(renewed); code != http.StatusOK {
		t.Fatalf("the member's renewed certificate answered %d", code)
	}
	if code := report(another); code != http.StatusForbidden {
		t.Fatalf("another key from the same authority answered %d, want 403", code)
	}
}
