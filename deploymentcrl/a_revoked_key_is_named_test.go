package deploymentcrl

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 0.5.0 candidate review: a revocation records the revoked certificate's public key, so the certificate
// renewal — which signs the same key under a new serial — can tell the key was revoked.
func TestARevocationNamesTheKeyItRevokes(t *testing.T) {
	f := makeFixture(t)
	authority, public := filepath.Join(t.TempDir(), "authority"), filepath.Join(t.TempDir(), "public")
	issuers := []Issuer{{f.root, f.rootKey}, {f.issuer, f.issuerKey}}
	if _, _, err := RevokedIdentities(authority, f.root); !errors.Is(err, ErrLedgerMissing) {
		t.Fatalf("a missing ledger was read as %v, not as missing", err)
	}
	if err := InitializeLedger(authority, f.root); err != nil {
		t.Fatal(err)
	}
	serials, keys, err := RevokedIdentities(authority, f.root)
	if err != nil || len(serials) != 0 || len(keys) != 0 {
		t.Fatalf("a ledger just made revoked something: %v %v %v", serials, keys, err)
	}
	if err := Refresh(authority, public, f.root, issuers, []Revocation{{Issuer: f.issuer, Certificate: f.leaf, Reason: 1}}, f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	serials, keys, err = RevokedIdentities(authority, f.root)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(f.leaf.RawSubjectPublicKeyInfo)
	id := Fingerprint(f.issuer)
	if !serials[id][f.leaf.SerialNumber.String()] || !keys[id][hex.EncodeToString(sum[:])] {
		t.Fatalf("the revocation does not name the serial and the key: %v %v", serials[id], keys[id])
	}
	other := sha256.Sum256(f.other.RawSubjectPublicKeyInfo)
	if keys[id][hex.EncodeToString(other[:])] || serials[id][f.other.SerialNumber.String()] {
		t.Fatal("another certificate's key or serial is named as revoked")
	}
}

// 0.5.0 candidate, third review: a ledger missing from a running issuer is not an empty one. Every reader refuses it
// — what the renewal checks, the refresh of the lists, a retirement, readiness — and none of them makes one: only the
// mint does, once; made again over a ledger that is there, it keeps what the ledger holds.
func TestAMissingLedgerIsNotAnEmptyOne(t *testing.T) {
	f := makeFixture(t)
	authority, public := filepath.Join(t.TempDir(), "authority"), filepath.Join(t.TempDir(), "public")
	issuers := []Issuer{{f.root, f.rootKey}, {f.issuer, f.issuerKey}}
	if err := os.MkdirAll(authority, 0o700); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(authority, "deployment-crl-ledger.json")
	for name, err := range map[string]error{
		"refresh":    Refresh(authority, public, f.root, issuers, nil, f.now),
		"retirement": Retire(authority, f.root, []*x509.Certificate{f.issuer}, []Revocation{{Issuer: f.issuer, Certificate: f.leaf, Reason: 1}}, f.now),
		"readiness":  Ready(authority, public, f.root, []*x509.Certificate{f.root, f.issuer}, f.now, time.Hour),
	} {
		if !errors.Is(err, ErrLedgerMissing) {
			t.Fatalf("%s with no ledger answered %v", name, err)
		}
	}
	if _, err := os.Stat(ledger); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a reader made the ledger it found missing")
	}
	if err := InitializeLedger(authority, f.root); err != nil {
		t.Fatal(err)
	}
	if err := Refresh(authority, public, f.root, issuers, []Revocation{{Issuer: f.issuer, Certificate: f.leaf, Reason: 1}}, f.now); err != nil {
		t.Fatal(err)
	}
	if err := InitializeLedger(authority, f.root); err != nil {
		t.Fatal(err)
	}
	serials, _, err := RevokedIdentities(authority, f.root)
	if err != nil || !serials[Fingerprint(f.issuer)][f.leaf.SerialNumber.String()] {
		t.Fatalf("making the ledger again lost a revocation: %v %v", serials, err)
	}
}
