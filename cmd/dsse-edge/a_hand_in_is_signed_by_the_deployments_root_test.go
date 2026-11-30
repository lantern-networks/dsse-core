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

	"github.com/lantern-networks/dsse-core/certrenewal"
)

// handInRootForTest is a deployment root, written where a control plane reads it, and its key.
func handInRootForTest(t *testing.T, dir string) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Deployment Root CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(der)
	path := filepath.Join(dir, "deployment-anchor.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, key, path
}

// ★★★ Measured 2026-11-26 on a lab whose clocks were moved forward: the minting machine handed its renewals in with
// the operator's API token, which lasted ninety days; the first renewals were due some 243 days in, every hand-in
// was refused with 401, and at the end of the year every Region served expired certificates. The hand-in is now
// signed by the deployment's root and checked against it: nothing else lets it in, and nothing in it expires.
func TestTheMintingMachinesHandInIsSignedByTheDeploymentsRoot(t *testing.T) {
	_, renewed, renewedLater, _, key := renewalChainForTest(t)
	dir := t.TempDir()
	root, rootKey, rootPath := handInRootForTest(t, dir)
	_, otherKey, _ := handInRootForTest(t, t.TempDir())

	store := newDeploymentCertificateRenewals(nil)
	store.rootPath = rootPath
	mux := http.NewServeMux()
	registerDeploymentCertificateRenewalRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	put := func(body []byte, signature string) (int, string) {
		r := httptest.NewRequest("PUT", "/deployment-certificates", bytes.NewReader(body))
		if signature != "" {
			r.Header.Set(certrenewal.HandInSignatureHeader, signature)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	sign := func(k *ecdsa.PrivateKey, body []byte) string {
		t.Helper()
		// A foreign key signs as if it were the root: SignHandIn refuses a key that is not the root's, so the signature
		// is made against a root of its own, which is what an outsider holds.
		r := root
		if k != rootKey {
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Not The Root"}, NotBefore: time.Now().Add(-time.Hour),
				NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
			r, _ = x509.ParseCertificate(der)
		}
		s, err := certrenewal.SignHandIn(r, k, body)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	answered := func() string {
		r := httptest.NewRequest("GET", "/deployment-certificates/"+key, nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var got struct {
			ChainPEM string `json:"chain_pem"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		return got.ChainPEM
	}

	body, _ := json.Marshal(map[string]any{"renewals": []string{renewedLater}})
	if code, msg := put(body, ""); code != http.StatusUnauthorized {
		t.Fatalf("an unsigned hand-in: %d %s", code, msg)
	}
	if code, msg := put(body, sign(otherKey, body)); code != http.StatusUnauthorized {
		t.Fatalf("a hand-in signed by another key: %d %s", code, msg)
	}
	other, _ := json.Marshal(map[string]any{"renewals": []string{renewed}})
	if code, msg := put(other, sign(rootKey, body)); code != http.StatusUnauthorized {
		t.Fatalf("a body the root did not sign, under a signature of another: %d %s", code, msg)
	}
	if answered() != "" {
		t.Fatal("a renewal from a hand-in the root did not sign is answered")
	}
	if code, msg := put(body, sign(rootKey, body)); code != http.StatusOK {
		t.Fatalf("the root's hand-in: %d %s", code, msg)
	}
	if answered() != renewedLater {
		t.Fatal("the renewal the root handed in is not answered")
	}
	// The same hand-in again — a replay — changes nothing: a renewal is kept only where it lasts longer.
	older, _ := json.Marshal(map[string]any{"renewals": []string{renewed}})
	if code, _ := put(older, sign(rootKey, older)); code != http.StatusOK || answered() != renewedLater {
		t.Fatalf("a signed hand-in of an earlier renewal displaced the later one (%d)", code)
	}

	// A withdrawal is kept for good, so it takes the root's signature too.
	withdraw, _ := json.Marshal(map[string]any{"withdrawn": []string{key}})
	if code, _ := put(withdraw, ""); code != http.StatusUnauthorized || answered() != renewedLater {
		t.Fatalf("an unsigned withdrawal was taken (%d)", code)
	}
	if code, _ := put(withdraw, sign(otherKey, withdraw)); code != http.StatusUnauthorized || answered() != renewedLater {
		t.Fatalf("a withdrawal signed by another key was taken (%d)", code)
	}
	if code, msg := put(withdraw, sign(rootKey, withdraw)); code != http.StatusOK || answered() != "" {
		t.Fatalf("the root's withdrawal: %d %s", code, msg)
	}

	// A field the hand-in does not have is refused, signed or not.
	odd := []byte(`{"renewals":[],"tenant":"acme"}`)
	if code, _ := put(odd, sign(rootKey, odd)); code != http.StatusBadRequest {
		t.Fatalf("a hand-in with an unknown field: %d", code)
	}

	// A control plane that cannot read the root keeps nothing, and says why.
	if err := os.Remove(rootPath); err != nil {
		t.Fatal(err)
	}
	if code, _ := put(body, sign(rootKey, body)); code != http.StatusServiceUnavailable {
		t.Fatalf("a control plane without the root: %d", code)
	}

	// An Edge that takes its configuration from a control plane refuses a hand-in, signed or not.
	_, edgeRootKey, edgeRootPath := handInRootForTest(t, t.TempDir())
	edgeStore := newDeploymentCertificateRenewals(nil)
	edgeStore.rootPath = edgeRootPath
	edgeMux := http.NewServeMux()
	registerDeploymentCertificateRenewalRoutes(edgeMux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, edgeStore, "https://admin.example.test")
	edgeRoot, _ := os.ReadFile(edgeRootPath)
	block, _ := pem.Decode(edgeRoot)
	edgeRootCert, _ := x509.ParseCertificate(block.Bytes)
	signed, _ := certrenewal.SignHandIn(edgeRootCert, edgeRootKey, body)
	r := httptest.NewRequest("PUT", "/deployment-certificates", bytes.NewReader(body))
	r.Header.Set(certrenewal.HandInSignatureHeader, signed)
	w := httptest.NewRecorder()
	edgeMux.ServeHTTP(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("an Edge sourced from a control plane answered a hand-in with %d", w.Code)
	}
	if list, _ := edgeStore.List(); len(list) != 0 {
		t.Fatal("the Edge kept a hand-in it refused")
	}
}

// The hand-in is a machine route on the control plane's data plane (authority.<deployment>), where the minting
// machine already asks for renewals; it is not on the admin surface, which is the operator's.
func TestTheSignedHandInIsOnTheDataPlane(t *testing.T) {
	if isAdminSurfacePath("/deployment-certificates") {
		t.Fatal("the signed hand-in is on the admin surface, which its data-plane door does not serve")
	}
	served := false
	dataPlaneOnlyMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PUT", "/deployment-certificates", nil))
	if !served {
		t.Fatal("the data plane does not serve the signed hand-in")
	}
	if *deploymentCertificateHandInRootFlag != "/deployment/deployment-anchor.pem" {
		t.Fatalf("a control plane reads the root at %s, where no container carries it", *deploymentCertificateHandInRootFlag)
	}
}
