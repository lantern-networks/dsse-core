package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Eighteenth review of 2026-11-20, P2-8: in the standard deployment the certificate and key a node serves are mounted
// read-only from the deployment's directory, so a replacement had nowhere to be written and its history nowhere to
// persist. The pair served is the node's own copy in its state directory: taken from the issued pair the first time,
// written by a replacement, kept across a restart, and taken again — the copy in force kept in the history first —
// when the installer issues another pair.
func TestTheServedPairIsTheNodesOwnCopy(t *testing.T) {
	deployment, state := t.TempDir(), t.TempDir()
	issuedCert, issuedKey := filepath.Join(deployment, "management.crt"), filepath.Join(deployment, "management.key")
	c1, k1 := rotationRecoveryPair(t, 11)
	if err := os.WriteFile(issuedCert, []byte(c1), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedKey, []byte(k1), 0o400); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	liveCert, liveKey := servedPairKeptByThisNode(state, issuedCert, issuedKey, now)
	if !strings.HasPrefix(liveCert, filepath.Join(state, servedCertificatesDirName, "management")) || deriveCertName(liveCert) != "management" {
		t.Fatalf("the pair served is not the node's own copy: %s", liveCert)
	}
	if got, _ := os.ReadFile(liveCert); string(got) != c1 {
		t.Fatal("the first copy is not the issued certificate")
	}
	if info, err := os.Stat(liveKey); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the copy of the key is readable by others: %v", err)
	}
	// A replacement writes the copy, never the deployment's files.
	c2, k2 := rotationRecoveryPair(t, 12)
	if err := saveNamedCertPair(liveCert, liveKey, []byte(c2), []byte(k2)); err != nil {
		t.Fatalf("a replacement could not write the node's copy: %v", err)
	}
	if got, _ := os.ReadFile(issuedCert); string(got) != c1 {
		t.Fatal("a replacement wrote the deployment's issued file")
	}
	// Started again with the same issued pair: the replacement stands.
	if again, _ := servedPairKeptByThisNode(state, issuedCert, issuedKey, now); again != liveCert {
		t.Fatalf("a restart moved the pair served: %s", again)
	}
	if got, _ := os.ReadFile(liveCert); string(got) != c2 {
		t.Fatal("a restart put the issued pair over the replacement")
	}
	// The installer issues another pair: it is taken, and the replacement in force is kept to roll back to.
	c3, k3 := rotationRecoveryPair(t, 13)
	if err := os.Chmod(issuedCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(issuedKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedCert, []byte(c3), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedKey, []byte(k3), 0o600); err != nil {
		t.Fatal(err)
	}
	if again, _ := servedPairKeptByThisNode(state, issuedCert, issuedKey, now); again != liveCert {
		t.Fatalf("a newly issued pair moved where the pair is served from: %s", again)
	}
	if got, _ := os.ReadFile(liveCert); string(got) != c3 {
		t.Fatal("the newly issued pair was not taken")
	}
	kept, err := listRetainedCertificates(liveCert, "management")
	if err != nil || len(kept) != 1 {
		t.Fatalf("the pair in force was not kept before the issued one replaced it: %v %v", kept, err)
	}
	if v, ok, _ := retainedCertificateVersion(liveCert, "management", kept[0].VersionNo); !ok || v.CertPEM != c2 || v.KeyPEM != k2 {
		t.Fatal("the version kept is not the replacement that was in force")
	}
	// The deployment's files point, for a while, at a certificate and a key that do not match: the copy in force stands
	// (nineteenth review of 2026-11-20).
	_, k4 := rotationRecoveryPair(t, 14)
	c4, _ := rotationRecoveryPair(t, 15)
	if err := os.WriteFile(issuedCert, []byte(c4), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedKey, []byte(k4), 0o600); err != nil {
		t.Fatal(err)
	}
	if again, _ := servedPairKeptByThisNode(state, issuedCert, issuedKey, now); again != liveCert {
		t.Fatalf("an issued pair that cannot be served moved where the pair is served from: %s", again)
	}
	if got, _ := os.ReadFile(liveCert); string(got) != c3 {
		t.Fatal("an issued pair that cannot be served replaced the copy in force")
	}
	// Another role's pair whose files share the name, in another directory, is a copy of its own (nineteenth review).
	otherDir := t.TempDir()
	c5, k5 := rotationRecoveryPair(t, 16)
	otherCert, otherKey := filepath.Join(otherDir, "management.crt"), filepath.Join(otherDir, "management.key")
	if err := os.WriteFile(otherCert, []byte(c5), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherKey, []byte(k5), 0o600); err != nil {
		t.Fatal(err)
	}
	if other, _ := servedPairKeptByThisNode(state, otherCert, otherKey, now); other == liveCert {
		t.Fatal("two pairs whose files share a name were given one copy")
	}
	if got, _ := os.ReadFile(liveCert); string(got) != c3 {
		t.Fatal("another role's pair replaced this one's copy")
	}
	// With no state directory, the issued pair is served as it is.
	if c, k := servedPairKeptByThisNode("", issuedCert, issuedKey, now); c != issuedCert || k != issuedKey {
		t.Fatalf("with no state directory the issued pair was moved: %s %s", c, k)
	}
}

// Eighteenth review of 2026-11-20, P3-16: a rollback that cannot be served — a version whose certificate has expired
// since it was kept — is refused before the certificate in force is kept, so the history does not grow by it.
func TestARollbackThatCannotBeServedKeepsNothing(t *testing.T) {
	cp, _, _, _ := rotationRecoveryFiles(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expired := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "node.test"}, DNSNames: []string{"node.test"},
		NotBefore: time.Now().Add(-3 * time.Hour), NotAfter: time.Now().Add(-time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, expired, expired, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	no, err := retainCertificate(cp, "node", certPEM, keyPEM, "test", "an expired version", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := listRetainedCertificates(cp, "node")
	mux := http.NewServeMux()
	registerCertsAdminRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, serverConfig{}, testEvaluator(), nil)
	body, _ := json.Marshal(map[string]any{"version_no": no, "node": servingNodeName(), "fingerprint_sha256": listed[0].FingerprintSHA256,
		"current_fingerprint_sha256": servedFingerprint("node")})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/certs/node/rollback", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a rollback to an expired version was answered %d", rec.Code)
	}
	if after, _ := listRetainedCertificates(cp, "node"); len(after) != len(listed) {
		t.Fatalf("a refused rollback kept a version: %d, then %d", len(listed), len(after))
	}
}
