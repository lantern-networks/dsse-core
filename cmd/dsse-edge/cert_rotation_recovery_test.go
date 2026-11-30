package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/certreload"
	"github.com/lantern-networks/dsse-core/durablefile"
)

func rotationRecoveryPair(t *testing.T, serial int64) (string, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "node.test"}, DNSNames: []string{"node.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
}
func rotationRecoveryFiles(t *testing.T) (string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	c, k := rotationRecoveryPair(t, 1)
	cp, kp := filepath.Join(dir, "node.crt"), filepath.Join(dir, "node.key")
	if err := os.WriteFile(cp, []byte(c), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, []byte(k), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := certreload.NewReloadableCert(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	old := certreload.Registered()
	certreload.SetRegistryForTest([]*certreload.ReloadableCert{r})
	t.Cleanup(func() { certreload.SetRegistryForTest(old) })
	return cp, kp, c, k
}
func TestCertificateKeyWriteRefusalKeepsRestartablePair(t *testing.T) {
	cp, kp, oldCert, oldKey := rotationRecoveryFiles(t)
	c, k := rotationRecoveryPair(t, 2)
	// A directory at the key path is a deterministic write failure even as root.
	if err := os.Remove(kp); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(kp, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := rotateNamedCert("node", c, k, time.Now()); err == nil {
		t.Fatal("key write should fail")
	}
	got, err := os.ReadFile(cp)
	if err != nil || string(got) != oldCert {
		t.Fatal("certificate changed before rejected key write")
	}
	if err := os.Remove(kp); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(kp, []byte(oldKey), 0600)
	if _, err := tls.LoadX509KeyPair(cp, kp); err != nil {
		t.Fatal("old pair is not restartable")
	}
}
func TestFirstCertificateReplacementRetainsOriginalForRollback(t *testing.T) {
	cp, kp, oldCert, oldKey := rotationRecoveryFiles(t)
	c, k := rotationRecoveryPair(t, 2)
	admin := func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }
	// The versions are kept on this node — no control plane is asked, and none holds a key (seventeenth review of
	// 2026-11-20).
	mux := http.NewServeMux()
	registerCertsAdminRoutes(mux, admin, serverConfig{}, testEvaluator(), nil)
	request := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRecorder()
		mux.ServeHTTP(r, httptest.NewRequest(method, path, bytes.NewReader(b)))
		return r
	}
	if r := request("PUT", "/admin/certs/node", certVersionSnapshot{CertPEM: c, KeyPEM: k}); r.Code != 200 {
		t.Fatalf("replace status %d %s", r.Code, r.Body)
	}
	kept, ok, err := retainedCertificateVersion(cp, "node", 1)
	if err != nil || !ok || kept.CertPEM != oldCert || kept.KeyPEM != oldKey {
		t.Fatalf("the first version kept is not the original pair: %v %v", ok, err)
	}
	if info, err := os.Stat(filepath.Join(certificateHistoryDir(cp, "node"), "1.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the kept version is readable by others: %v", err)
	}
	listed := request("GET", "/admin/certs/node/versions", nil)
	if listed.Code != 200 || bytes.Contains(listed.Body.Bytes(), []byte("PRIVATE KEY")) || bytes.Contains(listed.Body.Bytes(), []byte("BEGIN")) ||
		!bytes.Contains(listed.Body.Bytes(), []byte(`"version_no":1`)) {
		t.Fatalf("the history is not listed without key and PEM: %s", listed.Body)
	}
	// A rollback names the node that listed the version and its fingerprint (eighteenth review of 2026-11-20): without
	// them, from another node's list, or naming another certificate, nothing is changed.
	var list struct {
		Node     string               `json:"node"`
		Current  string               `json:"current_fingerprint_sha256"`
		Versions []certificateVersion `json:"versions"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &list); err != nil || list.Node == "" || list.Current == "" || len(list.Versions) != 1 {
		t.Fatalf("the list does not name the node that answered it: %s", listed.Body)
	}
	fingerprint := list.Versions[0].FingerprintSHA256
	for _, refused := range []struct {
		body map[string]any
		want int
	}{
		{map[string]any{"version_no": 1}, 400},
		{map[string]any{"version_no": 1, "node": list.Node, "fingerprint_sha256": fingerprint}, 400},
		{map[string]any{"version_no": 1, "node": "another-node", "fingerprint_sha256": fingerprint, "current_fingerprint_sha256": list.Current}, 409},
		{map[string]any{"version_no": 1, "node": list.Node, "fingerprint_sha256": strings.Repeat("0", 64), "current_fingerprint_sha256": list.Current}, 409},
		// Another certificate served since the list was read (nineteenth review of 2026-11-20).
		{map[string]any{"version_no": 1, "node": list.Node, "fingerprint_sha256": fingerprint, "current_fingerprint_sha256": strings.Repeat("1", 64)}, 409},
	} {
		if r := request("POST", "/admin/certs/node/rollback", refused.body); r.Code != refused.want {
			t.Fatalf("a rollback %v: %d, want %d", refused.body, r.Code, refused.want)
		}
	}
	if got, _ := os.ReadFile(cp); string(got) != c {
		t.Fatal("a refused rollback changed what is served")
	}
	if r := request("POST", "/admin/certs/node/rollback", map[string]any{"version_no": 1, "node": list.Node, "fingerprint_sha256": fingerprint, "current_fingerprint_sha256": list.Current}); r.Code != 200 {
		t.Fatalf("rollback status %d %s", r.Code, r.Body)
	}
	got, _ := os.ReadFile(cp)
	if string(got) != oldCert {
		t.Fatal("old certificate not restored")
	}
	got, _ = os.ReadFile(kp)
	if string(got) != oldKey {
		t.Fatal("old key not restored")
	}
	if _, err := certreload.NewReloadableCert(cp, kp); err != nil {
		t.Fatal(err)
	}
	// The one rolled back from is kept too, and a version this node does not hold is refused.
	if v, ok, _ := retainedCertificateVersion(cp, "node", 2); !ok || v.CertPEM != c {
		t.Fatal("the certificate rolled back from was not kept")
	}
	if r := request("POST", "/admin/certs/node/rollback", map[string]any{"version_no": 9, "node": list.Node, "fingerprint_sha256": fingerprint, "current_fingerprint_sha256": servedFingerprint("node")}); r.Code != 404 {
		t.Fatalf("a version this node does not hold was rolled back to: %d", r.Code)
	}
	// A replacement refused — a key that is not the certificate's — keeps no version (eighteenth review of 2026-11-20).
	_, otherKey := rotationRecoveryPair(t, 3)
	before, _ := listRetainedCertificates(cp, "node")
	if r := request("PUT", "/admin/certs/node", certVersionSnapshot{CertPEM: c, KeyPEM: otherKey}); r.Code != 400 {
		t.Fatalf("a pair that does not match was taken: %d", r.Code)
	}
	if after, _ := listRetainedCertificates(cp, "node"); len(after) != len(before) {
		t.Fatalf("a refused replacement kept a version: %d, then %d", len(before), len(after))
	}
	// A failed history write must stop the change before touching current material.
	if err := os.Chmod(certificateHistoryDir(cp, "node"), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(certificateHistoryDir(cp, "node"), 0o700) })
	r := request("PUT", "/admin/certs/node", certVersionSnapshot{CertPEM: c, KeyPEM: k})
	if r.Code != 503 {
		t.Fatalf("history unavailable status %d", r.Code)
	}
	got, _ = os.ReadFile(cp)
	if string(got) != oldCert {
		t.Fatal("history failure changed certificate")
	}
}

func TestCertificateCommitFailureRestoresBothFiles(t *testing.T) {
	for _, tc := range []struct {
		name         string
		failAt       int
		afterReplace bool
	}{
		{"second rename refused", 2, false},
		{"first flush unconfirmed", 1, true},
		{"second flush unconfirmed", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp, kp, oldCert, oldKey := rotationRecoveryFiles(t)
			c, k := rotationRecoveryPair(t, 2)
			calls := 0
			replace := func(from, to string) error {
				calls++
				if calls == tc.failAt {
					if !tc.afterReplace {
						return os.ErrPermission
					}
					if err := durablefile.Replace(from, to); err != nil {
						return err
					}
					return errors.Join(durablefile.ErrReplacedNotFlushed, os.ErrPermission)
				}
				return durablefile.Replace(from, to)
			}
			if err := saveNamedCertPairWithReplace(cp, kp, []byte(c), []byte(k), replace); err == nil {
				t.Fatal("injected failure reported success")
			}
			for p, want := range map[string]string{cp: oldCert, kp: oldKey} {
				got, err := os.ReadFile(p)
				if err != nil || string(got) != want {
					t.Fatal("previous pair was not restored")
				}
			}
			if _, err := tls.LoadX509KeyPair(cp, kp); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCertificateReplacementWithoutRemoteHistory(t *testing.T) {
	cp, kp, _, _ := rotationRecoveryFiles(t)
	cert, key := rotationRecoveryPair(t, 2)
	mux := http.NewServeMux()
	registerCertsAdminRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, serverConfig{}, testEvaluator(), nil)
	body, _ := json.Marshal(certVersionSnapshot{CertPEM: cert, KeyPEM: key})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("PUT", "/admin/certs/node", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("standalone replacement status %d", w.Code)
	}
	pair, err := tls.LoadX509KeyPair(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if leaf.SerialNumber.Int64() != 2 {
		t.Fatal("replacement was not persisted")
	}
}
