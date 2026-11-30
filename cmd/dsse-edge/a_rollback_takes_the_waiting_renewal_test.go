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
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/certreload"
)

// deploymentPairsForTest are certificates a deployment's authority issued for one key — serial 1 ending soonest,
// then 2, then 3 (the renewal) — with that key, and an operator's replacement for another key.
type deploymentPairsForTest struct {
	certs                     map[int64]string
	key, replacement, replKey string
}

func newDeploymentPairsForTest(t *testing.T) deploymentPairsForTest {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "management CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pemKey := func(k *ecdsa.PrivateKey) string {
		der, _ := x509.MarshalECPrivateKey(k)
		return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	}
	out := deploymentPairsForTest{certs: map[int64]string{}, key: pemKey(leafKey)}
	for serial, hours := range map[int64]time.Duration{1: 24, 2: 48, 3: 96} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "node.test"}, DNSNames: []string{"node.test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(hours * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		out.certs[serial] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	out.replacement, out.replKey = rotationRecoveryPair(t, 50)
	return out
}

// startServedPairForTest puts the deployment's pair (serial) where the installer does, has the node keep its copy, and
// registers the copy as served.
func startServedPairForTest(t *testing.T, p deploymentPairsForTest, serial int64) (state, issuedCert, issuedKey, liveCert, liveKey string, served *certreload.ReloadableCert) {
	t.Helper()
	deployment := t.TempDir()
	state = t.TempDir()
	issuedCert, issuedKey = filepath.Join(deployment, "management.crt"), filepath.Join(deployment, "management.key")
	if err := os.WriteFile(issuedCert, []byte(p.certs[serial]), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuedKey, []byte(p.key), 0o600); err != nil {
		t.Fatal(err)
	}
	liveCert, liveKey = servedPairKeptByThisNode(state, issuedCert, issuedKey, time.Now().UTC())
	served, err := certreload.NewReloadableCert(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	certreload.RegisterReloadable(served)
	t.Cleanup(func() { certreload.UnregisterReloadable(served) })
	return
}

func replaceServedForTest(t *testing.T, liveCert, liveKey, cert, key string) {
	t.Helper()
	certRotationMu.Lock()
	defer certRotationMu.Unlock()
	if err := saveNamedCertPair(liveCert, liveKey, []byte(cert), []byte(key)); err != nil {
		t.Fatal(err)
	}
	if _, err := certreload.ReloadAll(); err != nil {
		t.Fatal(err)
	}
}

func waitForServedSerialForTest(t *testing.T, served *certreload.ReloadableCert, want int64, why string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for servedSerialForTest(t, served) != want {
		if time.Now().After(deadline) {
			t.Fatalf("%s: serving serial %d, want %d", why, servedSerialForTest(t, served), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// 0.5.0 candidate re-review, P2: a renewal that arrives while an operator's replacement is served waits, and is taken
// once the deployment's pair is in force again — rolled back to the pair taken before the renewal, or to an earlier
// certificate the deployment issued for the same key.
func TestARollbackToTheDeploymentsPairTakesTheRenewalThatWaited(t *testing.T) {
	for _, rollTo := range []int64{2, 1} {
		p := newDeploymentPairsForTest(t)
		state, issuedCert, issuedKey, liveCert, liveKey, served := startServedPairForTest(t, p, 2)
		stop := make(chan struct{})
		takeUpRenewedServedPairsWhileRunning(state, [][2]string{{issuedCert, issuedKey}}, 20*time.Millisecond, stop)
		replaceServedForTest(t, liveCert, liveKey, p.replacement, p.replKey)
		writeInPlaceForTest(t, issuedCert, p.certs[3])
		time.Sleep(150 * time.Millisecond)
		if servedSerialForTest(t, served) != 50 {
			close(stop)
			t.Fatal("the renewal replaced the operator's replacement")
		}
		replaceServedForTest(t, liveCert, liveKey, p.certs[rollTo], p.key) // the rollback
		waitForServedSerialForTest(t, served, 3, "rolled back to the deployment's certificate "+string(rune('0'+rollTo)))
		close(stop)
	}
}

// 0.5.0 candidate re-review, P2: a renewal left waiting before the node restarted is taken after a rollback — the
// watcher of the restarted node offers it although the file did not change after the start.
func TestARenewalThatWaitedAcrossARestartIsTakenAfterARollback(t *testing.T) {
	p := newDeploymentPairsForTest(t)
	state, issuedCert, issuedKey, liveCert, liveKey, served := startServedPairForTest(t, p, 2)
	replaceServedForTest(t, liveCert, liveKey, p.replacement, p.replKey)
	writeInPlaceForTest(t, issuedCert, p.certs[3])
	servedPairKeptByThisNode(state, issuedCert, issuedKey, time.Now().UTC()) // the restart: the replacement stands
	stop := make(chan struct{})
	defer close(stop)
	takeUpRenewedServedPairsWhileRunning(state, [][2]string{{issuedCert, issuedKey}}, 20*time.Millisecond, stop)
	time.Sleep(100 * time.Millisecond)
	if servedSerialForTest(t, served) != 50 {
		t.Fatal("the renewal replaced the operator's replacement")
	}
	replaceServedForTest(t, liveCert, liveKey, p.certs[2], p.key)
	waitForServedSerialForTest(t, served, 3, "after a restart and a rollback")
}

// 0.5.0 candidate re-review, P2: rolling back from the Console to the deployment's pair takes the renewal that waited
// at once, and says so.
func TestARollbackFromTheConsoleTakesTheWaitingRenewalAtOnce(t *testing.T) {
	p := newDeploymentPairsForTest(t)
	_, issuedCert, _, liveCert, liveKey, served := startServedPairForTest(t, p, 2)
	no, err := retainCertificate(liveCert, "management", []byte(p.certs[2]), []byte(p.key), "test", "before the replacement", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	replaceServedForTest(t, liveCert, liveKey, p.replacement, p.replKey)
	writeInPlaceForTest(t, issuedCert, p.certs[3])
	listed, _ := listRetainedCertificates(liveCert, "management")
	var fingerprint string
	for _, v := range listed {
		if v.VersionNo == no {
			fingerprint = v.FingerprintSHA256
		}
	}
	mux := http.NewServeMux()
	registerCertsAdminRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, serverConfig{}, testEvaluator(), nil)
	body, _ := json.Marshal(map[string]any{"version_no": no, "node": servingNodeName(), "fingerprint_sha256": fingerprint,
		"current_fingerprint_sha256": servedFingerprint("management")})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/certs/management/rollback", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback answered %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		TookDeploymentRenewal bool `json:"took_deployment_renewal"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if !got.TookDeploymentRenewal || servedSerialForTest(t, served) != 3 {
		t.Fatalf("the rollback did not take the renewal at once (took=%v, serving %d)", got.TookDeploymentRenewal, servedSerialForTest(t, served))
	}
}
